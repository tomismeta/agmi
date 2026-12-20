use super::*;
use crate::config::Config;
use crate::runtime::host::{HostAccess, tests};
use crate::solver::contract::ModelSelection;
use crate::store::now;

fn paged_inventory(runtime: &HostAccess, count: usize) -> Inventory {
    let mut sources = [None, None, None, None];
    let mut rows = Vec::new();
    for (index, source) in sources.iter_mut().enumerate().take(count) {
        rows.push(json!({
            "answer_txid": format!("{:064x}", index + 1),
            "answer_epoch": 8,
            "answer": "burning candidate",
            "words": ["burn"],
            "pending_meta": {"expires_at_epoch": index + 10},
        }));
        let ts = now();
        *source = Some(InventorySource {
            observation: tests::observation(runtime, LaneId::Judge),
            started_at: ts,
            completed_at: ts,
            sequence: 1,
            rows: index..index + 1,
        });
    }
    Inventory {
        ids: rows
            .iter()
            .map(|row| row["answer_txid"].as_str().unwrap().to_owned())
            .collect(),
        response: Response {
            status: 200,
            body: json!({"assignments": rows, "has_more": true}),
            retry_after_seconds: None,
            read_failure: None,
        },
        sources,
        pages: count,
        start_offset: 0,
        offset: count as u64,
        complete: false,
        traversal_complete: false,
        overlapping_pages: false,
        more: count < 4,
        usable: true,
        eligible_candidates: 0,
        exclusions: Default::default(),
        excluded_work: Vec::new(),
        skipped_ungradable: std::collections::HashSet::new(),
        target: None,
    }
}

#[tokio::test]
async fn excluded_assignment_witnesses_are_public_bounded_and_explicitly_truncated() {
    let mut config = Config::default();
    config.capabilities.judge.mode = Mode::ReadOnly;
    let (_temp, mut runtime, _stop) = tests::fixture_with(config.clone());
    let mut inventory = paged_inventory(&runtime, 1);
    for index in 2..=40 {
        let id = format!("{index:064x}");
        inventory.ids.push(id.clone());
        let mut row = inventory.response.body["assignments"][0].clone();
        row["answer_txid"] = json!(id);
        inventory.response.body["assignments"]
            .as_array_mut()
            .unwrap()
            .push(row);
    }
    inventory.sources[0].as_mut().unwrap().rows = 0..40;
    inventory.complete = true;
    inventory.more = false;
    let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();
    for id in &inventory.ids {
        let store = tests::store(&mut runtime);
        let mut operation = store
            .seed_operation_for_test(
                LaneId::Judge,
                id,
                "prepared",
                &json!({}),
                store.control().unwrap(),
                &revision,
            )
            .unwrap();
        operation.state = "completed".into();
        operation.payload = Some(json!({"grade": 50}));
        store
            .seed_transition_for_test(&operation, "fixture_completed_judgment")
            .unwrap();
    }
    let mut lane = JudgeLane {
        inventory: Some(inventory),
        ..Default::default()
    };
    lane.select(&mut GradeServices::new(&mut runtime)).unwrap();
    let status = tests::store(&mut runtime).status(&config).unwrap();
    let assessment = &status["work"]["judge"]["assessment"];
    assert_eq!(assessment["locally_judgeable"], false);
    assert_eq!(assessment["exclusions"]["already_attempted"], 40);
    assert_eq!(assessment["excluded_work_truncated"], true);
    let witnesses = assessment["excluded_work"].as_array().unwrap();
    assert_eq!(witnesses.len(), 32);
    for (index, witness) in witnesses.iter().enumerate() {
        assert_eq!(witness["work_key"], format!("{:064x}", index + 1));
        assert_eq!(witness["reason"], "already_attempted");
        assert_eq!(witness.as_object().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn partial_page_is_assessed_before_next_read_and_hydration_cannot_renew_it() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.judge.mode = Mode::ReadOnly;
    let (_temp, mut runtime, _stop) = tests::fixture_with(config);
    tests::store(&mut runtime)
        .defer(LaneId::Judge, 3600)
        .unwrap();
    let inventory = paged_inventory(&runtime, 1);
    let original_deadline = inventory.source(0).observation.admit_before;
    let mut lane = JudgeLane {
        inventory: Some(inventory),
        ..Default::default()
    };
    let mut services = GradeServices::new(&mut runtime);
    lane.plan(&mut services).unwrap();
    let selected = lane
        .selected
        .as_ref()
        .expect("first page assessed immediately");
    assert_eq!(selected.observation.admit_before, original_deadline);
    assert!(
        matches!(
            lane.read.as_ref().map(|read| &read.kind),
            Some(JudgeReadKind::Page { .. })
        ),
        "assessment must precede the next page, not await the whole traversal"
    );
    lane.cancel(
        &mut services,
        tokio::time::Instant::now() + Duration::from_secs(2),
    )
    .await
    .unwrap();
    lane.selected = None;
    lane.inventory.as_mut().unwrap().more = true;
    lane.inventory.as_mut().unwrap().response.body["assignments"][0]
        .as_object_mut()
        .unwrap()
        .remove("answer_epoch");
    lane.plan(&mut services).unwrap();
    assert!(matches!(
        lane.read.as_ref().map(|read| &read.kind),
        Some(JudgeReadKind::Hydration { .. })
    ));
    lane.cancel(
        &mut services,
        tokio::time::Instant::now() + Duration::from_secs(2),
    )
    .await
    .unwrap();
    let id = format!("{:064x}", 1);
    let hydration = Response {
        status: 200,
        body: json!({"id": id, "body": {
            "type": "challenge", "epoch": 8, "words": ["burn"],
            "answer": "burning candidate"
        }}),
        retry_after_seconds: None,
        read_failure: None,
    };
    lane.accept_assignment(&mut services, &id, Some(&hydration))
        .unwrap();
    assert_eq!(
        lane.selected.as_ref().unwrap().observation.admit_before,
        original_deadline,
        "successful hydration retains its page's deadline"
    );
    lane.selected = None;
    lane.inventory.as_mut().unwrap().sources[0]
        .as_mut()
        .unwrap()
        .observation
        .admit_before = Instant::now() - Duration::from_secs(1);
    lane.accept_assignment(&mut services, &id, Some(&hydration))
        .unwrap();
    assert!(
        lane.selected.is_none(),
        "hydration must not renew an expired page"
    );
}

#[tokio::test]
async fn slow_pages_preserve_each_candidate_deadline_and_cannot_prove_stale_absence() {
    let mut config = Config::default();
    config.capabilities.judge.mode = Mode::ReadOnly;
    config.capabilities.judge.timeouts.read_http_seconds = 15;
    config
        .capabilities
        .judge
        .schedule
        .observation_max_age_seconds = 15;
    let (_temp, mut runtime, _stop) = tests::fixture_with(config);
    let mut inventory = paged_inventory(&runtime, 4);
    // Four six-second reads: at page four, page one is eighteen seconds old.
    let current = Instant::now();
    let wall = now();
    for (index, source) in inventory.sources.iter_mut().flatten().enumerate() {
        let age = (3 - index) as u64 * 6;
        source.completed_at = wall - age as i64;
        source.observation.admit_before =
            current - Duration::from_secs(age) + Duration::from_secs(15);
        source.observation.admit_before_unix = source.completed_at + 15;
    }
    inventory.complete = true;
    let second_deadline = inventory.source(1).observation.admit_before;
    let mut lane = JudgeLane {
        inventory: Some(inventory),
        ..Default::default()
    };
    {
        let mut services = GradeServices::new(&mut runtime);
        lane.select(&mut services).unwrap();
    }
    let selected = lane.selected.as_ref().unwrap();
    assert_eq!(selected.assignment.id, format!("{:064x}", 2));
    assert_eq!(selected.observation.admit_before, second_deadline);
    assert_eq!(
        lane.inventory
            .as_ref()
            .unwrap()
            .exclusions
            .get("observation_stale"),
        Some(&1)
    );
    let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();
    let store = tests::store(&mut runtime);
    let op = store
        .seed_operation_for_test(
            LaneId::Judge,
            &"f".repeat(64),
            "prepared",
            &json!({}),
            store.control().unwrap(),
            &revision,
        )
        .unwrap();
    lane.selected = None;
    lane.inventory.as_mut().unwrap().target = Some(Target::Prepared(Box::new(op.clone())));
    lane.select(&mut GradeServices::new(&mut runtime)).unwrap();
    assert!(
        lane.inventory.is_some(),
        "stale absence retains its target until the next bounded rediscovery"
    );
    assert_eq!(
        tests::store(&mut runtime)
            .operation(op.id)
            .unwrap()
            .unwrap()
            .state,
        "prepared"
    );
}

#[tokio::test]
async fn selected_candidate_entering_model_cooldown_is_replaced() {
    let mut config = Config::default();
    config.capabilities.judge.mode = Mode::ReadOnly;
    let (_temp, mut runtime, _stop) = tests::fixture_with(config);
    tests::store(&mut runtime)
        .defer(LaneId::Judge, 3600)
        .unwrap();
    let mut inventory = paged_inventory(&runtime, 2);
    inventory.more = false;
    inventory.complete = true;
    let mut lane = JudgeLane {
        inventory: Some(inventory),
        ..Default::default()
    };
    lane.select(&mut GradeServices::new(&mut runtime)).unwrap();
    let first = lane.selected.as_ref().unwrap().assignment.id.clone();
    let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();
    let store = tests::store(&mut runtime);
    let mut op = store
        .seed_operation_for_test(
            LaneId::Judge,
            &first,
            "generating",
            &json!({}),
            store.control().unwrap(),
            &revision,
        )
        .unwrap();
    op.state = "prelaunch_failed".into();
    op.next_at = runtime.deadline_now() + 3600;
    tests::store(&mut runtime)
        .seed_transition_for_test(&op, "fixture_model_cooldown")
        .unwrap();
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    assert_eq!(
        lane.selected.as_ref().unwrap().assignment.id,
        format!("{:064x}", 2)
    );
    assert_eq!(
        lane.inventory
            .as_ref()
            .unwrap()
            .exclusions
            .get("model_retry_cooldown"),
        Some(&1)
    );
}

#[tokio::test]
async fn partial_retries_preserve_inventory_failure_and_can_continue_paging() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.judge.mode = Mode::ReadOnly;
    let (temp, mut runtime, _stop) = tests::fixture_with(config);
    let config = Config::load(&temp.path().join("config.toml")).unwrap();
    let page = |index: usize, more: bool| {
        let inventory = paged_inventory(&runtime, index);
        json!({"assignments":[inventory.response.body["assignments"][index - 1].clone()],
            "has_more":more})
    };
    let bodies = vec![
        page(1, true),
        json!({"assignments":"malformed"}),
        page(1, true),
        page(2, true),
        page(3, true),
        page(4, true),
        page(1, true),
        page(1, false),
        page(1, false),
    ];
    let server = tokio::spawn(async move {
        for body in bodies {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            let body = body.to_string();
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        }
    });
    async fn collect_page(lane: &mut JudgeLane, runtime: &mut HostAccess) {
        tokio::time::timeout(
            Duration::from_secs(5),
            &mut lane.read.as_mut().expect("page admitted").flight.task,
        )
        .await
        .unwrap()
        .unwrap();
        lane.collect(&mut GradeServices::new(runtime)).unwrap();
    }
    let key = HostContext::discovery_key(LaneId::Judge);
    let mut lane = JudgeLane::default();
    assert!(
        lane.start_inventory(&mut GradeServices::new(&mut runtime), None)
            .unwrap()
    );
    collect_page(&mut lane, &mut runtime).await;
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    collect_page(&mut lane, &mut runtime).await;
    assert!(!lane.inventory.as_ref().unwrap().usable);
    assert_eq!(
        tests::store(&mut runtime)
            .read_backoff(&key)
            .unwrap()
            .failures,
        1
    );
    // Move only the elapsed retry deadline and failure anchor; keep the failed traversal evidence.
    let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "UPDATE read_state SET local_next_at=?1, last_failure_at=0 WHERE owner='judge' AND purpose='discovery'",
        [now() - 1],
    )
    .unwrap();
    let failure = tests::store(&mut runtime).read_backoff(&key).unwrap();
    assert!(
        lane.start_inventory(&mut GradeServices::new(&mut runtime), None)
            .unwrap()
    );
    for index in 0..4 {
        collect_page(&mut lane, &mut runtime).await;
        assert_eq!(
            tests::store(&mut runtime).read_backoff(&key).unwrap(),
            failure
        );
        if index < 3 {
            lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
            assert!(
                lane.read.is_some(),
                "retained failure must not deadlock pages"
            );
        }
    }
    assert!(!lane.inventory.as_ref().unwrap().more);
    assert!(!lane.inventory.as_ref().unwrap().complete);
    let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();
    let store = tests::store(&mut runtime);
    let op = store
        .seed_operation_for_test(
            LaneId::Judge,
            &format!("{:064x}", 1),
            "prepared",
            &json!({}),
            store.control().unwrap(),
            &revision,
        )
        .unwrap();
    assert!(
        lane.start_inventory(
            &mut GradeServices::new(&mut runtime),
            Some(Target::Prepared(Box::new(op)))
        )
        .unwrap()
    );
    collect_page(&mut lane, &mut runtime).await;
    assert!(!lane.inventory.as_ref().unwrap().more);
    assert!(!lane.inventory.as_ref().unwrap().complete);
    assert_eq!(
        tests::store(&mut runtime).read_backoff(&key).unwrap(),
        failure
    );
    let status = tests::store(&mut runtime).status(&config).unwrap();
    let discovery = status["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|read| read["owner"] == "judge" && read["purpose"] == "discovery")
        .unwrap();
    assert_eq!(discovery["failure_category"], "unusable_response");
    assert!(discovery["last_success_at"].is_null());
    for (status, category) in [(None, Some("timeout")), (Some(200), None)] {
        tests::store(&mut runtime)
            .read_finished(&key, status, category)
            .unwrap();
        let category: String = db
            .query_row(
                "SELECT failure_category FROM read_state WHERE owner='judge' AND purpose='discovery'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            category, "timeout",
            "new failure replaces retained evidence"
        );
    }
    assert!(
        lane.start_inventory(&mut GradeServices::new(&mut runtime), None)
            .unwrap()
    );
    collect_page(&mut lane, &mut runtime).await;
    assert!(!lane.inventory.as_ref().unwrap().complete);
    assert_eq!(
        tests::store(&mut runtime).judge_inventory_offset().unwrap(),
        0
    );
    assert_eq!(
        tests::store(&mut runtime)
            .read_backoff(&key)
            .unwrap()
            .failures,
        failure.failures,
        "a tail-only end page is not whole-inventory recovery"
    );
    assert!(
        lane.start_inventory(&mut GradeServices::new(&mut runtime), None)
            .unwrap()
    );
    collect_page(&mut lane, &mut runtime).await;
    assert!(lane.inventory.as_ref().unwrap().complete);
    assert_eq!(
        tests::store(&mut runtime)
            .read_backoff(&key)
            .unwrap()
            .failures,
        0
    );
    let recovered: (Option<String>, Option<i64>) = db
        .query_row(
            "SELECT failure_category,last_success_at FROM read_state WHERE owner='judge' AND purpose='discovery'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert!(recovered.0.is_none());
    assert!(recovered.1.is_some());
    server.await.unwrap();
}

#[tokio::test]
async fn aggregate_assessment_expires_with_earliest_page_not_selected_or_last_page() {
    let mut config = Config::default();
    config.capabilities.judge.mode = Mode::ReadOnly;
    let (temp, mut runtime, _stop) = tests::fixture_with(config);
    let config = Config::load(&temp.path().join("config.toml")).unwrap();
    runtime.heartbeat().unwrap();
    let mut inventory = paged_inventory(&runtime, 2);
    inventory.complete = true;
    inventory.more = false;
    let earliest = now() + 2;
    let first = inventory.sources[0].as_mut().unwrap();
    first.observation.admit_before = Instant::now() + Duration::from_secs(2);
    first.observation.admit_before_unix = earliest;
    let last = inventory.sources[1].as_mut().unwrap();
    last.observation.admit_before = Instant::now() + Duration::from_secs(60);
    last.observation.admit_before_unix = now() + 60;
    let candidate = inventory.ids[1].clone();
    let lane = JudgeLane {
        inventory: Some(inventory),
        ..Default::default()
    };
    for candidate in [Some(candidate.as_str()), None] {
        lane.report(
            &GradeServices::new(&mut runtime),
            Some(candidate.is_some()),
            None,
            candidate,
        )
        .unwrap();
        let status = tests::store(&mut runtime).status(&config).unwrap();
        let participation = &status["lane_participation"]["judge"];
        // Multi-page offset/limit inventories cannot prove atomic negative absence without
        // a server snapshot cursor, so they report `bounded_partial` while still expiring
        // with the earliest page's deadline.
        assert_eq!(
            participation["assessment"]["completeness"],
            "bounded_partial"
        );
        assert_eq!(participation["assessment"]["valid_until"], earliest);
        assert_eq!(participation["freshness"], "current_observation");
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let last = &lane.inventory.as_ref().unwrap().source(1).observation;
    assert!(
        GradeServices::new(&mut runtime)
            .observation_current(last)
            .unwrap()
    );
    let status = tests::store(&mut runtime).status(&config).unwrap();
    assert_eq!(status["lane_participation"]["judge"]["freshness"], "stale");
}

#[tokio::test]
async fn bounded_target_search_continues_past_duplicate_pages_and_tail_absence_is_partial() {
    for pending in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.judge.mode = Mode::ReadOnly;
        let (_temp, mut runtime, _stop) = tests::fixture_with(config);
        let row = |id: String| {
            json!({
                "answer_txid":id,"answer_epoch":8,"answer":"burning candidate","words":["burn"]
            })
        };
        let first = (1..=100)
            .map(|id| row(format!("{id:064x}")))
            .collect::<Vec<_>>();
        let target_id = "f".repeat(64);
        let tail = row(target_id.clone());
        let server = tokio::spawn(async move {
            for offset in [0, 100, 200, 300, 400, 0] {
                let (stream, request) = tests::accept(&listener).await;
                assert!(request.contains(&format!("offset={offset}")), "{request}");
                assert!(request.contains("limit=100"), "{request}");
                let body = if offset == 400 {
                    json!({"assignments":[tail.clone()],"has_more":false})
                } else {
                    // A moving view may repeat every ID without repeating
                    // its offset. Such pages must not reset the traversal.
                    json!({"assignments":first.clone(),"has_more":true})
                };
                tests::reply(stream, 200, None, body).await;
            }
        });
        let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();
        let store = tests::store(&mut runtime);
        let op = store
            .seed_operation_for_test(
                LaneId::Judge,
                &target_id,
                "prepared",
                &json!({}),
                store.control().unwrap(),
                &revision,
            )
            .unwrap();
        let target = if pending {
            Target::Pending(
                PendingWorkKey {
                    operation: GradeServices::new(&mut runtime).binding(&op).unwrap(),
                    request_digest: "pending-digest".into(),
                },
                target_id.clone(),
            )
        } else {
            Target::Prepared(Box::new(op.clone()))
        };
        let mut lane = JudgeLane::default();
        assert!(
            lane.start_inventory(&mut GradeServices::new(&mut runtime), Some(target.clone()),)
                .unwrap()
        );
        for page in 0..4 {
            tokio::time::timeout(
                Duration::from_secs(5),
                &mut lane.read.as_mut().unwrap().flight.task,
            )
            .await
            .unwrap()
            .unwrap();
            lane.collect(&mut GradeServices::new(&mut runtime)).unwrap();
            if page < 3 {
                lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
            }
        }
        assert_eq!(lane.inventory.as_ref().unwrap().pages, 4);
        assert_eq!(lane.inventory.as_ref().unwrap().ids.len(), 100);
        assert!(!lane.inventory.as_ref().unwrap().more);
        lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
        assert!(
            lane.read.is_none(),
            "a bounded slice waits for its next scheduled cycle"
        );
        assert_eq!(
            tests::store(&mut runtime).judge_inventory_offset().unwrap(),
            400
        );
        assert_eq!(
            tests::store(&mut runtime)
                .operation(op.id)
                .unwrap()
                .unwrap()
                .state,
            "prepared"
        );

        // Reconstructing the controller must use the journal's continuation,
        // not a transient field from the old in-memory inventory.
        lane = JudgeLane::default();
        assert!(
            lane.start_inventory(&mut GradeServices::new(&mut runtime), Some(target.clone()),)
                .unwrap()
        );
        tokio::time::timeout(
            Duration::from_secs(5),
            &mut lane.read.as_mut().unwrap().flight.task,
        )
        .await
        .unwrap()
        .unwrap();
        lane.collect(&mut GradeServices::new(&mut runtime)).unwrap();
        assert_eq!(
            lane.candidates(&GradeServices::new(&mut runtime))
                .unwrap()
                .candidates,
            vec![target_id],
        );
        assert!(!lane.inventory.as_ref().unwrap().complete);
        assert_eq!(
            tests::store(&mut runtime).judge_inventory_offset().unwrap(),
            0
        );
        // Even an explicit end flag only completes this tail window. It
        // cannot retire a target omitted from the beginning of the list.
        lane.inventory.as_mut().unwrap().target = Some(Target::Prepared(Box::new(op.clone())));
        lane.inventory.as_mut().unwrap().ids[0] = "e".repeat(64);
        lane.inventory.as_mut().unwrap().response.body["assignments"][0]["answer_txid"] =
            json!("e".repeat(64));
        lane.select(&mut GradeServices::new(&mut runtime)).unwrap();
        assert_eq!(
            tests::store(&mut runtime)
                .operation(op.id)
                .unwrap()
                .unwrap()
                .state,
            "prepared"
        );
        assert!(
            lane.start_inventory(&mut GradeServices::new(&mut runtime), Some(target),)
                .unwrap()
        );
        tokio::time::timeout(
            Duration::from_secs(5),
            &mut lane.read.as_mut().unwrap().flight.task,
        )
        .await
        .unwrap()
        .unwrap();
        lane.collect(&mut GradeServices::new(&mut runtime)).unwrap();
        assert_eq!(lane.inventory.as_ref().unwrap().start_offset, 0);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn overlapping_zero_offset_pages_cannot_retire_an_unseen_preparation() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.judge.mode = Mode::ReadOnly;
    let (_temp, mut runtime, _stop) = tests::fixture_with(config);
    let server = tokio::spawn(async move {
        for (offset, ids, more) in [
            (0, vec![1, 2], true),
            (2, vec![2, 3], true),
            (4, vec![4], false),
        ] {
            let (stream, request) = tests::accept(&listener).await;
            assert!(request.contains(&format!("offset={offset}")), "{request}");
            let rows = ids
                .into_iter()
                .map(|id| {
                    json!({
                        "answer_txid":format!("{id:064x}"),"answer_epoch":8,
                        "answer":"burning candidate","words":["burn"]
                    })
                })
                .collect::<Vec<_>>();
            tests::reply(
                stream,
                200,
                None,
                json!({"assignments":rows,"has_more":more}),
            )
            .await;
        }
    });
    let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();
    let store = tests::store(&mut runtime);
    let op = store
        .seed_operation_for_test(
            LaneId::Judge,
            &"f".repeat(64),
            "prepared",
            &json!({}),
            store.control().unwrap(),
            &revision,
        )
        .unwrap();
    let mut lane = JudgeLane::default();
    assert!(
        lane.start_inventory(
            &mut GradeServices::new(&mut runtime),
            Some(Target::Prepared(Box::new(op.clone()))),
        )
        .unwrap()
    );
    for page in 0..3 {
        tokio::time::timeout(
            Duration::from_secs(5),
            &mut lane.read.as_mut().unwrap().flight.task,
        )
        .await
        .unwrap()
        .unwrap();
        lane.collect(&mut GradeServices::new(&mut runtime)).unwrap();
        if page == 2 {
            assert!(!lane.inventory.as_ref().unwrap().complete);
        }
        lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    }
    server.await.unwrap();
    assert!(lane.inventory.is_none());
    assert_eq!(
        tests::store(&mut runtime)
            .operation(op.id)
            .unwrap()
            .unwrap()
            .state,
        "prepared"
    );
    assert!(lane.ready.is_none());
    assert!(!lane.model.busy());
}

#[tokio::test]
async fn blocked_judge_draft_revalidates_and_only_changed_input_retires() {
    for changed in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.judge.mode = Mode::Active;
        config
            .capabilities
            .judge
            .participation
            .max_unresolved_operations = 1.into();
        let (_temp, mut runtime, _stop) = tests::fixture_with(config);
        tests::store(&mut runtime)
            .defer(LaneId::Judge, 3600)
            .unwrap();
        let inventory = paged_inventory(&runtime, 1);
        let id = inventory.ids[0].clone();
        let assignment = parse_selected_assignment(&inventory.response, &id, None).unwrap();
        let task = GradeServices::new(&mut runtime)
            .task(&assignment)
            .unwrap()
            .unwrap();
        let input = json!({"solver":task.request(),"challenge_fingerprint":null});
        let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();
        let store = tests::store(&mut runtime);
        let mut prior = store
            .seed_operation_for_test(
                LaneId::Judge,
                &"a".repeat(64),
                "prepared",
                &input,
                store.control().unwrap(),
                &revision,
            )
            .unwrap();
        prior.state = "dispatching".into();
        store
            .seed_transition_for_test(&prior, "fixture_grade_dispatch")
            .unwrap();
        prior.state = "unknown".into();
        prior.next_at = now() + 3600;
        store
            .seed_transition_for_test(&prior, "fixture_unknown_grade")
            .unwrap();
        let mut op = store
            .seed_operation_for_test(
                LaneId::Judge,
                &id,
                "prepared",
                &input,
                store.control().unwrap(),
                &revision,
            )
            .unwrap();
        op.payload =
            Some(json!({"assignment":id,"score":2,"reasoning":"Grounded grade reasoning."}));
        store
            .seed_transition_for_test(&op, "fixture_prepared_grade")
            .unwrap();
        assert!(!runtime.admission_allowed(&op).unwrap());
        let mut lane = JudgeLane::default();
        lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
        assert!(
            matches!(lane.read.as_ref().and_then(|read| read.target.as_ref()),
            Some(Target::Prepared(current)) if current.id == op.id)
        );
        // Complete only the assignment flight; the unrelated identity
        // request remains fenced and is cancelled at shutdown.
        let mut response = inventory.response;
        response.body["has_more"] = json!(false);
        if changed {
            response.body["assignments"][0]["answer"] = json!("changed candidate");
        }
        let (stream, request) = tests::accept(&listener).await;
        if request.contains("/assignments") {
            tests::reply(stream, 200, None, response.body).await;
        } else {
            tests::reply(stream, 503, None, json!({"error":"unavailable"})).await;
            let (stream, request) = tests::accept(&listener).await;
            assert!(request.contains("/assignments"), "{request}");
            tests::reply(stream, 200, None, response.body).await;
        }
        tokio::time::timeout(
            Duration::from_secs(5),
            &mut lane.read.as_mut().unwrap().flight.task,
        )
        .await
        .unwrap()
        .unwrap();
        lane.collect(&mut GradeServices::new(&mut runtime)).unwrap();
        lane.select(&mut GradeServices::new(&mut runtime)).unwrap();
        assert_eq!(
            tests::store(&mut runtime)
                .operation(op.id)
                .unwrap()
                .unwrap()
                .state,
            if changed { "discarded" } else { "prepared" }
        );
        assert_eq!(lane.ready.is_some(), !changed);
        assert_eq!(
            tests::store(&mut runtime)
                .operation(prior.id)
                .unwrap()
                .unwrap()
                .state,
            "unknown"
        );
        lane.cancel(
            &mut GradeServices::new(&mut runtime),
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
        runtime.shutdown().await.unwrap();
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.judge.mode = Mode::Active;
    config
        .capabilities
        .judge
        .participation
        .max_unresolved_operations = 1.into();
    let (temp, mut runtime, _stop) = tests::fixture_with(config);
    tests::store(&mut runtime)
        .defer(LaneId::Judge, 3600)
        .unwrap();
    let inventory = paged_inventory(&runtime, 1);
    let id = inventory.ids[0].clone();
    let assignment = parse_selected_assignment(&inventory.response, &id, None).unwrap();
    let task = GradeServices::new(&mut runtime)
        .task(&assignment)
        .unwrap()
        .unwrap();
    let input = json!({"solver":task.request(),"challenge_fingerprint":null});
    let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();
    let store = tests::store(&mut runtime);
    let mut op = store
        .seed_operation_for_test(
            LaneId::Judge,
            &id,
            "prepared",
            &input,
            store.control().unwrap(),
            &revision,
        )
        .unwrap();
    op.payload = Some(json!({"assignment":id,"score":2,"reasoning":"Grounded grade reasoning."}));
    store
        .seed_transition_for_test(&op, "fixture_prepared_grade")
        .unwrap();
    let config_path = temp.path().join("config.toml");
    let mut reloaded = Config::load(&config_path).unwrap();
    reloaded.capabilities.judge.mode = Mode::Off;
    std::fs::write(&config_path, toml::to_string(&reloaded).unwrap()).unwrap();
    runtime.reload().unwrap();
    let mut lane = JudgeLane::default();
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    assert!(lane.read.is_none());
    assert!(lane.ready.is_none());
    assert_eq!(
        tests::store(&mut runtime)
            .operation(op.id)
            .unwrap()
            .unwrap()
            .state,
        "discarded"
    );
    let events = tests::store(&mut runtime).events(20).unwrap();
    assert!(events.as_array().unwrap().iter().any(|event| {
        event["event"] == "unsent_admission_closed" && event["operation_id"] == op.id
    }));
    runtime.shutdown().await.unwrap();
}

#[test]
fn pending_grade_binds_candidate_history_and_waits_on_observation_expiry() {
    let mut assignment = Assignment {
        id: "a".repeat(64),
        epoch: 8,
        answer: "burning candidate".into(),
        words: vec!["burn".into()],
        author: Some("author".into()),

        author_prior: Default::default(),
    };
    let task = GradeTask::new(SolverRequest {
        id: "request".into(),
        kind: LaneId::Judge,
        epoch: 8,
        words: assignment.words.clone(),
        min_chars: 0,
        max_chars: 0,
        assignment: Some(assignment.id.clone()),
        candidate: Some(assignment.answer.clone()),
        history: Vec::new(),
        guidance: String::new(),
        core_guidance: "Evaluate protocol input.".into(),
        author_history: Some(assignment.author_prior.clone()),
        candidate_author: assignment.author.clone(),
    })
    .unwrap();
    let stamp = AdmissionStampSnapshot {
        account_generation: 1,
        lane_control_revision: 7,
        authority_epoch: 3,
        lane_config_revision: "config".into(),
    };
    let producer = ModelProducerProvenance {
        operation: OperationBinding {
            database_id: "db".into(),
            operation_id: 9,
            lane_id: LaneId::Judge,
            binding_revision: 0,
        },
        task_kind: "grade".into(),
        request_id: "request".into(),
        request_digest: "digest".into(),
        lane_config_revision: "config".into(),
        requested: ModelSelection::new(&crate::config::ModelConfig::default()).unwrap(),
        preflight_admission: stamp.clone(),
        created_at: 1,
    };
    let completed = Instant::now();
    let observation = Observation {
        stamp,
        admit_before: completed + Duration::from_secs(10),
        admit_before_unix: 11,
    };
    let descriptor = || PendingWorkRef {
        key: PendingWorkKey {
            operation: producer.operation.clone(),
            request_digest: producer.request_digest.clone(),
        },
        task: &task,
        producer: &producer,
    };
    assert!(matches!(
        match_pending(
            &assignment,
            descriptor(),
            observation.clone(),
            "config",
            true
        ),
        PendingInputDecision::Unchanged(_)
    ));
    assert!(matches!(
        match_pending(
            &assignment,
            descriptor(),
            observation.clone(),
            "config",
            false
        ),
        PendingInputDecision::Wait(PendingWaitReason::ObservationStale)
    ));
    assignment.author_prior.coverage = crate::protocol::EvidenceCoverage::Supplied;
    assert!(matches!(
        match_pending(
            &assignment,
            descriptor(),
            observation.clone(),
            "config",
            true
        ),
        PendingInputDecision::Retire(PendingRetirementReason::InputChanged)
    ));
    assignment.author_prior = Default::default();
    assignment.answer.push('!');
    assert!(matches!(
        match_pending(&assignment, descriptor(), observation, "config", true),
        PendingInputDecision::Retire(PendingRetirementReason::InputChanged)
    ));
}

#[tokio::test]
async fn negative_inventory_uses_pre_request_started_at_and_fails_closed_across_multiple_pages() {
    let mut config = Config::default();
    config.capabilities.judge.mode = Mode::ReadOnly;
    let (_temp, mut runtime, _stop) = tests::fixture_with(config.clone());
    let wall = now();
    let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();

    // 1. Single-page complete offset-0 inventory: negative absence IS `complete` and MUST
    //    publish `started_at` (pre-request timestamp), NOT the later `completed_at`.
    let mut single = paged_inventory(&runtime, 1);
    let single_started = wall - 42;
    let single_completed = wall - 35;
    single.sources[0].as_mut().unwrap().started_at = single_started;
    single.sources[0].as_mut().unwrap().completed_at = single_completed;
    single.complete = true;
    single.more = false;
    {
        let store = tests::store(&mut runtime);
        let mut operation = store
            .seed_operation_for_test(
                LaneId::Judge,
                &single.ids[0],
                "prepared",
                &json!({}),
                store.control().unwrap(),
                &revision,
            )
            .unwrap();
        operation.state = "completed".into();
        operation.payload = Some(json!({"grade": 50}));
        store
            .seed_transition_for_test(&operation, "fixture_completed_judgment")
            .unwrap();
    }
    let mut single_lane = JudgeLane {
        inventory: Some(single),
        ..Default::default()
    };
    single_lane
        .select(&mut GradeServices::new(&mut runtime))
        .unwrap();
    let status = tests::store(&mut runtime).status(&config).unwrap();
    let assessment = &status["work"]["judge"]["assessment"];
    assert_eq!(assessment["completeness"], "complete");
    assert_eq!(assessment["negative_proof"], "single_page_request_start");
    assert_eq!(assessment["locally_judgeable"], false);
    assert_eq!(
        assessment["observed_at"].as_i64(),
        Some(single_started),
        "single-page negative absence MUST publish pre-request started_at, not later completed_at"
    );

    // 2. Multi-page offset/limit inventory (even with has_more=false and zero overlaps):
    //    MUST report `bounded_partial` (never `complete`), publish earliest `started_at`,
    //    and MUST NOT retire an absent prepared target as `request_no_longer_current`.
    let mut multi = paged_inventory(&runtime, 2);
    let page1_started = wall - 45;
    let page1_completed = wall - 40;
    let page2_started = wall - 10;
    let page2_completed = wall - 5;
    multi.sources[0].as_mut().unwrap().started_at = page1_started;
    multi.sources[0].as_mut().unwrap().completed_at = page1_completed;
    multi.sources[1].as_mut().unwrap().started_at = page2_started;
    multi.sources[1].as_mut().unwrap().completed_at = page2_completed;
    multi.complete = true;
    multi.more = false;
    for id in &multi.ids[1..] {
        let store = tests::store(&mut runtime);
        let mut operation = store
            .seed_operation_for_test(
                LaneId::Judge,
                id,
                "prepared",
                &json!({}),
                store.control().unwrap(),
                &revision,
            )
            .unwrap();
        operation.state = "completed".into();
        operation.payload = Some(json!({"grade": 50}));
        store
            .seed_transition_for_test(&operation, "fixture_completed_judgment")
            .unwrap();
    }
    let absent_target = {
        let store = tests::store(&mut runtime);
        store
            .seed_operation_for_test(
                LaneId::Judge,
                &"a".repeat(64),
                "prepared",
                &json!({}),
                store.control().unwrap(),
                &revision,
            )
            .unwrap()
    };
    let mut target_multi = paged_inventory(&runtime, 2);
    target_multi.complete = true;
    target_multi.more = false;
    target_multi.target = Some(Target::Prepared(Box::new(absent_target.clone())));
    let mut target_lane = JudgeLane {
        inventory: Some(target_multi),
        ..Default::default()
    };
    target_lane
        .select(&mut GradeServices::new(&mut runtime))
        .unwrap();
    assert_eq!(
        tests::store(&mut runtime)
            .operation(absent_target.id)
            .unwrap()
            .unwrap()
            .state,
        "prepared",
        "multi-page offset/limit miss must NOT retire prepared target as request_no_longer_current"
    );

    let mut multi_lane = JudgeLane {
        inventory: Some(multi),
        ..Default::default()
    };
    multi_lane
        .select(&mut GradeServices::new(&mut runtime))
        .unwrap();
    let multi_status = tests::store(&mut runtime).status(&config).unwrap();
    let multi_assessment = &multi_status["work"]["judge"]["assessment"];
    assert_eq!(
        multi_assessment["completeness"], "bounded_partial",
        "multi-page offset/limit negative inventory must fail closed as bounded_partial"
    );
    assert!(
        multi_assessment["negative_proof"].is_null(),
        "multi-page offset/limit inventory must not emit single_page_request_start negative proof"
    );
    assert_eq!(multi_assessment["locally_judgeable"], false);
    assert_eq!(
        multi_assessment["observed_at"].as_i64(),
        Some(page1_started),
        "multi-page negative inventory must publish earliest page started_at watermark"
    );
}

#[tokio::test]
async fn multi_page_discovery_recovers_read_health_without_claiming_atomic_absence() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.judge.mode = Mode::ReadOnly;
    let (_temp, mut runtime, _stop) = tests::fixture_with(config.clone());
    let key = crate::store::ReadKey::Discovery {
        lane: LaneId::Judge,
        source: crate::store::DiscoverySource::Assignments,
    };
    assert!(tests::store(&mut runtime).read_started(&key).unwrap());
    tests::store(&mut runtime)
        .read_finished(&key, Some(503), Some("http_5xx"))
        .unwrap();
    tests::store(&mut runtime).fail_read(&key, 0, 0, 0).unwrap();
    // Expire backoff timer and failure anchor immediately while preserving `failures > 0` so next discovery runs now.
    let db = rusqlite::Connection::open(_temp.path().join("state/state.sqlite3")).unwrap();
    db.execute(
        "UPDATE read_state SET local_next_at=0, last_failure_at=0 WHERE owner='judge' AND purpose='discovery'",
        [],
    )
    .unwrap();
    assert!(
        tests::store(&mut runtime)
            .read_backoff(&key)
            .unwrap()
            .failures
            > 0
    );

    let page1 = json!({
        "assignments": [{
            "answer_txid": format!("{:064x}", 1),
            "answer_epoch": 8,
            "answer": "candidate one",
            "words": ["burn"]
        }],
        "has_more": true
    });
    let page2 = json!({
        "assignments": [{
            "answer_txid": format!("{:064x}", 2),
            "answer_epoch": 8,
            "answer": "candidate two",
            "words": ["burn"]
        }],
        "has_more": false
    });
    let server = tokio::spawn(async move {
        let (s1, req1) = tests::accept(&listener).await;
        assert!(req1.contains("offset=0"), "{req1}");
        tests::reply(s1, 200, None, page1).await;
        let (s2, req2) = tests::accept(&listener).await;
        assert!(req2.contains("offset=1"), "{req2}");
        tests::reply(s2, 200, None, page2).await;
    });

    let mut lane = JudgeLane::default();
    assert!(
        lane.start_inventory(&mut GradeServices::new(&mut runtime), None)
            .unwrap()
    );
    tokio::time::timeout(
        Duration::from_secs(5),
        &mut lane.read.as_mut().unwrap().flight.task,
    )
    .await
    .unwrap()
    .unwrap();
    lane.collect(&mut GradeServices::new(&mut runtime)).unwrap();
    assert_eq!(lane.inventory.as_ref().unwrap().pages, 1);
    assert!(lane.inventory.as_ref().unwrap().more);
    // Still mid-traversal: prior discovery failure is not cleared yet.
    assert!(
        tests::store(&mut runtime)
            .read_backoff(&key)
            .unwrap()
            .failures
            > 0
    );
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        &mut lane.read.as_mut().unwrap().flight.task,
    )
    .await
    .unwrap()
    .unwrap();
    lane.collect(&mut GradeServices::new(&mut runtime)).unwrap();
    assert_eq!(lane.inventory.as_ref().unwrap().pages, 2);
    assert!(lane.inventory.as_ref().unwrap().traversal_complete);
    assert!(
        !lane.inventory.as_ref().unwrap().complete,
        "multi-page offset/limit traversal must remain non-atomic for negative absence"
    );
    assert_eq!(
        tests::store(&mut runtime)
            .read_backoff(&key)
            .unwrap()
            .failures,
        0,
        "clean full multi-page offset-0 -> has_more:false traversal MUST recover discovery read health"
    );
    server.await.unwrap();
}

#[tokio::test]
async fn contradictory_offset_echo_is_rejected_and_does_not_retire_target() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.judge.mode = Mode::Active;
    let (_temp, mut runtime, _stop) = tests::fixture_with(config);
    let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();
    let store = tests::store(&mut runtime);
    let op = store
        .seed_operation_for_test(
            LaneId::Judge,
            &"d".repeat(64),
            "prepared",
            &json!({}),
            store.control().unwrap(),
            &revision,
        )
        .unwrap();

    // Server answers an `offset=0` query with a contradictory `"offset": 50` empty final page!
    let server = tokio::spawn(async move {
        let (stream, req) = tests::accept(&listener).await;
        assert!(req.contains("offset=0"), "{req}");
        tests::reply(
            stream,
            200,
            None,
            json!({"offset": 50, "assignments": [], "has_more": false}),
        )
        .await;
    });

    let mut lane = JudgeLane::default();
    assert!(
        lane.start_inventory(
            &mut GradeServices::new(&mut runtime),
            Some(Target::Prepared(Box::new(op.clone()))),
        )
        .unwrap()
    );
    tokio::time::timeout(
        Duration::from_secs(5),
        &mut lane.read.as_mut().unwrap().flight.task,
    )
    .await
    .unwrap()
    .unwrap();
    lane.collect(&mut GradeServices::new(&mut runtime)).unwrap();
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    server.await.unwrap();

    assert!(
        lane.inventory.is_none(),
        "contradictory echoed offset must reject the page without constructing complete inventory"
    );
    assert_eq!(
        tests::store(&mut runtime)
            .operation(op.id)
            .unwrap()
            .unwrap()
            .state,
        "prepared",
        "contradictory echoed offset must never retire prepared target as discarded"
    );
    let key = crate::store::ReadKey::Discovery {
        lane: LaneId::Judge,
        source: crate::store::DiscoverySource::Assignments,
    };
    assert!(
        tests::store(&mut runtime)
            .read_backoff(&key)
            .unwrap()
            .failures
            > 0,
        "contradictory echoed offset must fail discovery inventory evaluation"
    );

    // Nonzero cursor receiving server-clamped `offset: 0` must reset cursor to 0 (never wedge).
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config2 = Config::default();
    config2.network.base_url = format!("http://{}", listener2.local_addr().unwrap());
    config2.capabilities.judge.mode = Mode::ReadOnly;
    let (_temp2, mut runtime2, _stop2) = tests::fixture_with(config2);
    tests::store(&mut runtime2)
        .set_judge_inventory_offset(50)
        .unwrap();
    let server2 = tokio::spawn(async move {
        let (stream, req) = tests::accept(&listener2).await;
        assert!(req.contains("offset=50"), "{req}");
        tests::reply(
            stream,
            200,
            None,
            json!({"offset": 0, "assignments": [], "has_more": false}),
        )
        .await;
    });
    let mut lane2 = JudgeLane::default();
    assert!(
        lane2
            .start_inventory(&mut GradeServices::new(&mut runtime2), None)
            .unwrap()
    );
    tokio::time::timeout(
        Duration::from_secs(5),
        &mut lane2.read.as_mut().unwrap().flight.task,
    )
    .await
    .unwrap()
    .unwrap();
    lane2
        .collect(&mut GradeServices::new(&mut runtime2))
        .unwrap();
    server2.await.unwrap();
    assert_eq!(
        tests::store(&mut runtime2)
            .judge_inventory_offset()
            .unwrap(),
        0,
        "mismatched echoed offset on a nonzero cursor must reset judge_inventory_offset to 0"
    );

    // Mixed clamped+malformed page (`offset: 0`, invalid `assignments`) on nonzero cursor
    // MUST also reset judge_inventory_offset to 0 instead of wedging!
    let listener3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config3 = Config::default();
    config3.network.base_url = format!("http://{}", listener3.local_addr().unwrap());
    config3.capabilities.judge.mode = Mode::ReadOnly;
    let (_temp3, mut runtime3, _stop3) = tests::fixture_with(config3);
    tests::store(&mut runtime3)
        .set_judge_inventory_offset(50)
        .unwrap();
    let server3 = tokio::spawn(async move {
        let (stream, req) = tests::accept(&listener3).await;
        assert!(req.contains("offset=50"), "{req}");
        tests::reply(
            stream,
            200,
            None,
            json!({"offset": 0, "assignments": "not-an-array", "has_more": false}),
        )
        .await;
    });
    let mut lane3 = JudgeLane::default();
    assert!(
        lane3
            .start_inventory(&mut GradeServices::new(&mut runtime3), None)
            .unwrap()
    );
    tokio::time::timeout(
        Duration::from_secs(5),
        &mut lane3.read.as_mut().unwrap().flight.task,
    )
    .await
    .unwrap()
    .unwrap();
    lane3
        .collect(&mut GradeServices::new(&mut runtime3))
        .unwrap();
    server3.await.unwrap();
    assert_eq!(
        tests::store(&mut runtime3)
            .judge_inventory_offset()
            .unwrap(),
        0,
        "clamped+malformed page on nonzero cursor must still reset judge_inventory_offset to 0"
    );
}

#[tokio::test]
async fn five_page_multi_window_discovery_recovers_read_health_without_claiming_complete() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.judge.mode = Mode::ReadOnly;
    let (_temp, mut runtime, _stop) = tests::fixture_with(config);

    // Seed a prior discovery failure so we prove window 1 (4 pages) keeps failure > 0 and
    // window 2 (page 5 reaching has_more:false) cleanly clears failures while remaining partial.
    let key = crate::store::ReadKey::Discovery {
        lane: LaneId::Judge,
        source: crate::store::DiscoverySource::Assignments,
    };
    assert!(tests::store(&mut runtime).read_started(&key).unwrap());
    tests::store(&mut runtime)
        .read_finished(&key, Some(503), Some("http_5xx"))
        .unwrap();
    tests::store(&mut runtime).fail_read(&key, 0, 0, 0).unwrap();
    let db = rusqlite::Connection::open(_temp.path().join("state/state.sqlite3")).unwrap();
    db.execute(
        "UPDATE read_state SET local_next_at=0, last_failure_at=0 WHERE owner='judge' AND purpose='discovery'",
        [],
    )
    .unwrap();
    assert!(
        tests::store(&mut runtime)
            .read_backoff(&key)
            .unwrap()
            .failures
            > 0
    );

    let server = tokio::spawn(async move {
        for idx in 0..5u64 {
            let (stream, req) = tests::accept(&listener).await;
            assert!(req.contains(&format!("offset={idx}")), "{req}");
            tests::reply(
                stream,
                200,
                None,
                json!({
                    "offset": idx,
                    "assignments": [{
                        "answer_txid": format!("{:064x}", idx + 10),
                        "answer_epoch": 9,
                        "answer": format!("candidate {idx}"),
                        "words": ["burn"]
                    }],
                    "has_more": idx < 4
                }),
            )
            .await;
        }
    });

    let mut lane = JudgeLane::default();
    // Window 1: pages 0, 1, 2, 3 (4-page cap)
    assert!(
        lane.start_inventory(&mut GradeServices::new(&mut runtime), None)
            .unwrap()
    );
    for page_num in 1..=4 {
        tokio::time::timeout(
            Duration::from_secs(5),
            &mut lane.read.as_mut().unwrap().flight.task,
        )
        .await
        .unwrap()
        .unwrap();
        lane.collect(&mut GradeServices::new(&mut runtime)).unwrap();
        assert_eq!(lane.inventory.as_ref().unwrap().pages, page_num);
        if page_num < 4 {
            lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
        }
    }
    assert!(!lane.inventory.as_ref().unwrap().more);
    assert_eq!(
        tests::store(&mut runtime).judge_inventory_offset().unwrap(),
        4
    );
    assert!(
        tests::store(&mut runtime)
            .read_backoff(&key)
            .unwrap()
            .failures
            > 0,
        "failure must persist after bounded 4-page window 1 before reaching has_more:false"
    );

    // Window 2: page 4 (offset=4, has_more:false) completes the 5-page sweep!
    assert!(
        lane.start_inventory(&mut GradeServices::new(&mut runtime), None)
            .unwrap()
    );
    tokio::time::timeout(
        Duration::from_secs(5),
        &mut lane.read.as_mut().unwrap().flight.task,
    )
    .await
    .unwrap()
    .unwrap();
    lane.collect(&mut GradeServices::new(&mut runtime)).unwrap();
    server.await.unwrap();

    assert_eq!(
        tests::store(&mut runtime).judge_inventory_offset().unwrap(),
        0
    );
    assert!(lane.inventory.as_ref().unwrap().traversal_complete);
    assert!(
        !lane.inventory.as_ref().unwrap().complete,
        "5-page sweep must never assert complete single-page negative absence"
    );
    assert_eq!(
        tests::store(&mut runtime)
            .read_backoff(&key)
            .unwrap()
            .failures,
        0,
        "clean 5-page multi-window sweep reaching has_more:false must recover discovery read health"
    );

    // Separate fixture: a 2-page traversal with an OVERLAPPING ID MUST disqualify
    // `traversal_complete` and leave prior discovery failure `failures > 0`!
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config2 = Config::default();
    config2.network.base_url = format!("http://{}", listener2.local_addr().unwrap());
    config2.capabilities.judge.mode = Mode::ReadOnly;
    let (_temp2, mut runtime2, _stop2) = tests::fixture_with(config2);
    assert!(tests::store(&mut runtime2).read_started(&key).unwrap());
    tests::store(&mut runtime2)
        .read_finished(&key, Some(503), Some("http_5xx"))
        .unwrap();
    tests::store(&mut runtime2)
        .fail_read(&key, 0, 0, 0)
        .unwrap();
    let db2 = rusqlite::Connection::open(_temp2.path().join("state/state.sqlite3")).unwrap();
    db2.execute(
        "UPDATE read_state SET local_next_at=0, last_failure_at=0 WHERE owner='judge' AND purpose='discovery'",
        [],
    )
    .unwrap();
    let dup_id = format!("{:064x}", 99);
    let dup_id_clone = dup_id.clone();
    let server2 = tokio::spawn(async move {
        let (s1, req1) = tests::accept(&listener2).await;
        assert!(req1.contains("offset=0"), "{req1}");
        tests::reply(
            s1,
            200,
            None,
            json!({
                "offset": 0,
                "assignments": [{"answer_txid": dup_id_clone, "answer_epoch": 9, "answer": "dup", "words": ["burn"]}],
                "has_more": true
            }),
        )
        .await;
        let (s2, req2) = tests::accept(&listener2).await;
        assert!(req2.contains("offset=1"), "{req2}");
        tests::reply(
            s2,
            200,
            None,
            json!({
                "offset": 1,
                "assignments": [{"answer_txid": dup_id, "answer_epoch": 9, "answer": "dup", "words": ["burn"]}],
                "has_more": false
            }),
        )
        .await;
    });
    let mut lane2 = JudgeLane::default();
    assert!(
        lane2
            .start_inventory(&mut GradeServices::new(&mut runtime2), None)
            .unwrap()
    );
    for step in 0..2 {
        tokio::time::timeout(
            Duration::from_secs(5),
            &mut lane2.read.as_mut().unwrap().flight.task,
        )
        .await
        .unwrap()
        .unwrap();
        lane2
            .collect(&mut GradeServices::new(&mut runtime2))
            .unwrap();
        if step == 0 {
            lane2.plan(&mut GradeServices::new(&mut runtime2)).unwrap();
        }
    }
    server2.await.unwrap();
    assert!(lane2.inventory.as_ref().unwrap().overlapping_pages);
    assert!(!lane2.inventory.as_ref().unwrap().traversal_complete);
    assert!(
        tests::store(&mut runtime2)
            .read_backoff(&key)
            .unwrap()
            .failures
            > 0,
        "overlapping multi-page traversal must not recover discovery read health"
    );

    // Separate fixture: a 5-page sweep across an AUTHORITY CHANGE between window 1 and window 2
    // MUST NOT clear discovery read failure using a prefix collected under old authority!
    let listener3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config3 = Config::default();
    config3.network.base_url = format!("http://{}", listener3.local_addr().unwrap());
    config3.capabilities.judge.mode = Mode::ReadOnly;
    let (_temp3, mut runtime3, _stop3) = tests::fixture_with(config3);
    assert!(tests::store(&mut runtime3).read_started(&key).unwrap());
    tests::store(&mut runtime3)
        .read_finished(&key, Some(503), Some("http_5xx"))
        .unwrap();
    tests::store(&mut runtime3)
        .fail_read(&key, 0, 0, 0)
        .unwrap();
    let db3 = rusqlite::Connection::open(_temp3.path().join("state/state.sqlite3")).unwrap();
    db3.execute(
        "UPDATE read_state SET local_next_at=0, last_failure_at=0 WHERE owner='judge' AND purpose='discovery'",
        [],
    )
    .unwrap();
    let server3 = tokio::spawn(async move {
        for idx in 0..5u64 {
            let (stream, req) = tests::accept(&listener3).await;
            assert!(req.contains(&format!("offset={idx}")), "{req}");
            tests::reply(
                stream,
                200,
                None,
                json!({
                    "offset": idx,
                    "assignments": [{
                        "answer_txid": format!("{:064x}", idx + 200),
                        "answer_epoch": 9,
                        "answer": format!("auth-change {idx}"),
                        "words": ["burn"]
                    }],
                    "has_more": idx < 4
                }),
            )
            .await;
        }
    });
    let mut lane3 = JudgeLane::default();
    assert!(
        lane3
            .start_inventory(&mut GradeServices::new(&mut runtime3), None)
            .unwrap()
    );
    for page_num in 1..=4 {
        tokio::time::timeout(
            Duration::from_secs(5),
            &mut lane3.read.as_mut().unwrap().flight.task,
        )
        .await
        .unwrap()
        .unwrap();
        lane3
            .collect(&mut GradeServices::new(&mut runtime3))
            .unwrap();
        if page_num < 4 {
            lane3.plan(&mut GradeServices::new(&mut runtime3)).unwrap();
        }
    }
    // Advance account control generation (authority stamp change) between window 1 and window 2!
    db3.execute(
        "UPDATE control SET generation = generation + 1 WHERE singleton=1",
        [],
    )
    .unwrap();
    assert!(
        lane3
            .start_inventory(&mut GradeServices::new(&mut runtime3), None)
            .unwrap()
    );
    tokio::time::timeout(
        Duration::from_secs(5),
        &mut lane3.read.as_mut().unwrap().flight.task,
    )
    .await
    .unwrap()
    .unwrap();
    lane3
        .collect(&mut GradeServices::new(&mut runtime3))
        .unwrap();
    server3.await.unwrap();
    assert!(
        !lane3.inventory.as_ref().unwrap().traversal_complete,
        "cross-authority multi-window tail must not mark traversal_complete"
    );
    assert!(
        tests::store(&mut runtime3)
            .read_backoff(&key)
            .unwrap()
            .failures
            > 0,
        "cross-authority multi-window tail must not clear discovery failure using old-authority prefix"
    );

    // Separate fixture: 5-page CROSS-WINDOW repetition (`A, B, C, D, A`) where page 5 repeats
    // page 1's ID `A` across window 1 -> window 2 MUST NOT clear discovery failure!
    let listener4 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config4 = Config::default();
    config4.network.base_url = format!("http://{}", listener4.local_addr().unwrap());
    config4.capabilities.judge.mode = Mode::ReadOnly;
    let (_temp4, mut runtime4, _stop4) = tests::fixture_with(config4);
    assert!(tests::store(&mut runtime4).read_started(&key).unwrap());
    tests::store(&mut runtime4)
        .read_finished(&key, Some(503), Some("http_5xx"))
        .unwrap();
    tests::store(&mut runtime4)
        .fail_read(&key, 0, 0, 0)
        .unwrap();
    let db4 = rusqlite::Connection::open(_temp4.path().join("state/state.sqlite3")).unwrap();
    db4.execute(
        "UPDATE read_state SET local_next_at=0, last_failure_at=0 WHERE owner='judge' AND purpose='discovery'",
        [],
    )
    .unwrap();
    let server4 = tokio::spawn(async move {
        let page_ids = [
            format!("{:064x}", 301u64),
            format!("{:064x}", 302u64),
            format!("{:064x}", 303u64),
            format!("{:064x}", 304u64),
            format!("{:064x}", 301u64),
        ];
        for (idx, id) in page_ids.into_iter().enumerate() {
            let (stream, req) = tests::accept(&listener4).await;
            assert!(req.contains(&format!("offset={idx}")), "{req}");
            tests::reply(
                stream,
                200,
                None,
                json!({
                    "offset": idx,
                    "assignments": [{
                        "answer_txid": id,
                        "answer_epoch": 9,
                        "answer": format!("repeat-window {idx}"),
                        "words": ["burn"]
                    }],
                    "has_more": idx < 4
                }),
            )
            .await;
        }
    });
    let mut lane4 = JudgeLane::default();
    assert!(
        lane4
            .start_inventory(&mut GradeServices::new(&mut runtime4), None)
            .unwrap()
    );
    for page_num in 1..=4 {
        tokio::time::timeout(
            Duration::from_secs(5),
            &mut lane4.read.as_mut().unwrap().flight.task,
        )
        .await
        .unwrap()
        .unwrap();
        lane4
            .collect(&mut GradeServices::new(&mut runtime4))
            .unwrap();
        if page_num < 4 {
            lane4.plan(&mut GradeServices::new(&mut runtime4)).unwrap();
        }
    }
    assert!(
        lane4
            .start_inventory(&mut GradeServices::new(&mut runtime4), None)
            .unwrap()
    );
    tokio::time::timeout(
        Duration::from_secs(5),
        &mut lane4.read.as_mut().unwrap().flight.task,
    )
    .await
    .unwrap()
    .unwrap();
    lane4
        .collect(&mut GradeServices::new(&mut runtime4))
        .unwrap();
    server4.await.unwrap();
    assert!(lane4.inventory.as_ref().unwrap().overlapping_pages);
    assert!(!lane4.inventory.as_ref().unwrap().traversal_complete);
    assert!(
        tests::store(&mut runtime4)
            .read_backoff(&key)
            .unwrap()
            .failures
            > 0
    );
}

#[tokio::test]
async fn prepared_judge_revalidation_requires_matching_payload_target() {
    let mut config = Config::default();
    config.capabilities.judge.mode = Mode::Active;
    let (_temp, mut runtime, _stop) = tests::fixture_with(config);
    let assign_ok = format!("{:064x}", 901u64);
    let assign_mismatch = format!("{:064x}", 903u64);
    let assign_other = format!("{:064x}", 904u64);
    let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();
    let control = tests::store(&mut runtime).control().unwrap();
    let db = rusqlite::Connection::open(_temp.path().join("state/state.sqlite3")).unwrap();

    let canonical_raw = |assign_id: &str| {
        format!(
            r#"{{"solver":{{"id":"j1","kind":"judge","epoch":9,"assignment":"{assign_id}","candidate":"candidate answer text","words":["burn"],"author_history":{{"entries":[],"coverage":"missing"}},"candidate_author":null,"min_chars":1,"max_chars":500,"history":[],"core_guidance":"","guidance":""}}}}"#
        )
    };
    let make_inventory = |rt: &HostAccess, assign_id: &str, op: Operation| {
        let ts = now();
        Inventory {
            ids: vec![assign_id.to_owned()],
            response: Response {
                status: 200,
                body: json!({
                    "assignments": [{
                        "answer_txid": assign_id,
                        "answer_epoch": 9,
                        "answer": "candidate answer text",
                        "words": ["burn"]
                    }],
                    "has_more": false
                }),
                retry_after_seconds: None,
                read_failure: None,
            },
            sources: [
                Some(InventorySource {
                    observation: tests::observation(rt, LaneId::Judge),
                    started_at: ts,
                    completed_at: ts,
                    sequence: 1,
                    rows: 0..1,
                }),
                None,
                None,
                None,
            ],
            pages: 1,
            start_offset: 0,
            offset: 1,
            complete: true,
            traversal_complete: true,
            overlapping_pages: false,
            more: false,
            usable: true,
            eligible_candidates: 1,
            exclusions: Default::default(),
            excluded_work: Vec::new(),
            skipped_ungradable: std::collections::HashSet::new(),
            target: Some(Target::Prepared(Box::new(op))),
        }
    };

    let mut op_ok = tests::store(&mut runtime)
        .seed_operation_for_test(
            LaneId::Judge,
            &assign_ok,
            "prepared",
            &json!({}),
            control,
            &revision,
        )
        .unwrap();
    op_ok.payload = Some(json!({
        "assignment": assign_ok,
        "score": 2,
        "reasoning": "Grounded evaluation matching the candidate answer."
    }));
    tests::store(&mut runtime)
        .seed_transition_for_test(&op_ok, "fixture_prepared_grade_ok")
        .unwrap();
    db.execute(
        "UPDATE operations SET request=?1 WHERE id=?2",
        rusqlite::params![canonical_raw(&assign_ok), op_ok.id],
    )
    .unwrap();
    let reloaded_ok = tests::store(&mut runtime)
        .operation(op_ok.id)
        .unwrap()
        .unwrap();
    let mut lane_ok = JudgeLane {
        inventory: Some(make_inventory(&runtime, &assign_ok, reloaded_ok)),
        ..Default::default()
    };
    lane_ok
        .accept_assignment(&mut GradeServices::new(&mut runtime), &assign_ok, None)
        .unwrap();
    assert!(lane_ok.ready.is_some());
    db.execute(
        "UPDATE operations SET state='discarded' WHERE id=?1",
        [op_ok.id],
    )
    .unwrap();

    let mut op_mismatch = tests::store(&mut runtime)
        .seed_operation_for_test(
            LaneId::Judge,
            &assign_mismatch,
            "prepared",
            &json!({}),
            control,
            &revision,
        )
        .unwrap();
    op_mismatch.payload = Some(json!({
        "assignment": assign_other,
        "score": 2,
        "reasoning": "Grounded evaluation targeting a different assignment."
    }));
    tests::store(&mut runtime)
        .seed_transition_for_test(&op_mismatch, "fixture_prepared_grade_mismatch")
        .unwrap();
    db.execute(
        "UPDATE operations SET request=?1 WHERE id=?2",
        rusqlite::params![canonical_raw(&assign_mismatch), op_mismatch.id],
    )
    .unwrap();
    let reloaded_mismatch = tests::store(&mut runtime)
        .operation(op_mismatch.id)
        .unwrap()
        .unwrap();
    let mut lane_mismatch = JudgeLane {
        inventory: Some(make_inventory(
            &runtime,
            &assign_mismatch,
            reloaded_mismatch,
        )),
        ..Default::default()
    };
    lane_mismatch
        .accept_assignment(
            &mut GradeServices::new(&mut runtime),
            &assign_mismatch,
            None,
        )
        .unwrap();
    assert!(lane_mismatch.ready.is_none());
    assert_eq!(
        tests::store(&mut runtime)
            .operation(op_mismatch.id)
            .unwrap()
            .unwrap()
            .state,
        "discarded"
    );
}

#[tokio::test]
async fn ungradable_skip_preserves_inventory_index_alignment() {
    let mut config = Config::default();
    config.capabilities.judge.mode = Mode::Active;
    let (_temp, mut runtime, _stop) = tests::fixture_with(config);
    let mut inv = paged_inventory(&runtime, 2);
    let bad_id = inv.ids[0].clone();
    let good_id = inv.ids[1].clone();
    inv.skipped_ungradable.insert(bad_id);
    let lane = JudgeLane {
        inventory: Some(inv),
        ..Default::default()
    };
    let sel = lane.candidates(&GradeServices::new(&mut runtime)).unwrap();
    assert_eq!(sel.candidates, vec![good_id.clone()]);
    assert_eq!(sel.exclusions.get("task_context_invalid"), Some(&1));
    assert_eq!(sel.excluded_work, vec![(0, "task_context_invalid")]);
    let inv_ref = lane.inventory.as_ref().unwrap();
    assert_eq!(inv_ref.ids.len(), 2);
    assert_eq!(inv_ref.candidate_source(&good_id).unwrap().rows, 1..2);
}

#[cfg(unix)]
async fn verify_judge_identity(
    runtime: &mut HostAccess,
    listener: &tokio::net::TcpListener,
    temp: &tempfile::TempDir,
) {
    let loaded = Config::load(&temp.path().join("config.toml")).unwrap();
    GradeServices::new(runtime).start_identity().unwrap();
    let (stream, _) = tests::accept(listener).await;
    tests::reply(
        stream,
        200,
        None,
        json!({"address": loaded.network.address, "chain_id": loaded.network.chain}),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !runtime.permit_current().unwrap() {
            runtime.collect().await.unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn completed_targeted_inventory_consumed_before_overdue_refresh_for_pending_and_prepared() {
    use std::os::unix::fs::PermissionsExt;

    for absent in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.judge.mode = Mode::Active;
        let (temp, mut runtime, _stop) = tests::fixture_with(config);
        verify_judge_identity(&mut runtime, &listener, &temp).await;
        let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();
        let target_id = format!("{:064x}", 1);
        let input = serde_json::to_value(Input {
            challenge_fingerprint: None,
            solver: SolverRequest {
                id: "prepared-judge".into(),
                kind: LaneId::Judge,
                epoch: 8,
                words: vec!["burn".into()],
                min_chars: 0,
                max_chars: 0,
                assignment: Some(target_id.clone()),
                candidate: Some("burning candidate".into()),
                history: Vec::new(),
                guidance: String::new(),
                core_guidance: "Judge.".into(),
                candidate_author: None,
                author_history: Some(Default::default()),
            },
        })
        .unwrap();
        let store = tests::store(&mut runtime);
        let mut op = store
            .seed_operation_for_test(
                LaneId::Judge,
                &target_id,
                "prepared",
                &input,
                store.control().unwrap(),
                &revision,
            )
            .unwrap();
        op.payload = Some(json!({
            "assignment": target_id,
            "score": 2,
            "reasoning": "Grounded grade reasoning."
        }));
        store
            .seed_transition_for_test(&op, "fixture_prepared_target")
            .unwrap();

        let mut inv = paged_inventory(&runtime, 1);
        inv.complete = true;
        inv.more = false;
        inv.response.body["has_more"] = json!(false);
        if absent {
            inv.ids.clear();
            inv.response.body["assignments"] = json!([]);
            inv.sources[0].as_mut().unwrap().rows = 0..0;
        }
        inv.target = Some(Target::Prepared(Box::new(op.clone())));
        let mut lane = JudgeLane {
            inventory: Some(inv),
            ..Default::default()
        };
        assert!(
            GradeServices::new(&mut runtime)
                .discovery_allowed()
                .unwrap()
        );
        lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
        assert!(lane.read.is_none());
        assert!(lane.inventory.is_none());
        if absent {
            assert!(lane.ready.is_none());
            assert_eq!(
                tests::store(&mut runtime)
                    .operation(op.id)
                    .unwrap()
                    .unwrap()
                    .state,
                "discarded"
            );
        } else {
            assert!(lane.ready.is_some());
            assert_eq!(
                tests::store(&mut runtime)
                    .operation(op.id)
                    .unwrap()
                    .unwrap()
                    .state,
                "prepared"
            );
        }
        runtime.shutdown().await.unwrap();
    }

    for absent in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.judge.mode = Mode::Active;
        config.capabilities.judge.timeouts.model_seconds = 10;
        let solver_dir = tempfile::tempdir().unwrap();
        let interpreter = solver_dir.path().join("fake-judge-interp");
        let executable = solver_dir.path().join("fake-judge-hermes");
        std::fs::write(&interpreter, "#!/bin/sh\nsleep 2\n").unwrap();
        std::fs::set_permissions(&interpreter, std::fs::Permissions::from_mode(0o700)).unwrap();
        let cmd =
            serde_json::to_string(&vec![interpreter.to_str().unwrap(), "-I", "-c", "fixture"])
                .unwrap();
        std::fs::write(&executable, format!("#!/bin/sh\nprintf '%s' '{cmd}'\n")).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        config.capabilities.judge.model.executable = executable;
        let (temp, mut runtime, _stop) = tests::fixture_with(config);
        verify_judge_identity(&mut runtime, &listener, &temp).await;

        let target_id = format!("{:064x}", 1);
        let assignment = Assignment {
            id: target_id.clone(),
            epoch: 8,
            answer: "burning candidate".into(),
            words: vec!["burn".into()],
            author: None,
            author_prior: Default::default(),
        };
        let obs = tests::observation(&runtime, LaneId::Judge);
        let mut lane = JudgeLane::default();
        let task = GradeServices::new(&mut runtime)
            .task(&assignment)
            .unwrap()
            .unwrap();
        assert!(
            GradeServices::new(&mut runtime)
                .begin_model(&mut lane.model, task, &target_id, &obs)
                .unwrap()
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while lane.model.pending_work().is_none() {
                GradeServices::new(&mut runtime)
                    .collect_model(&mut lane.model)
                    .unwrap();
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let key = lane.model.pending_work().unwrap().key;
        let op_id = key.operation.operation_id;

        let mut inv = paged_inventory(&runtime, 1);
        inv.complete = true;
        inv.more = false;
        inv.response.body["has_more"] = json!(false);
        if absent {
            inv.ids.clear();
            inv.response.body["assignments"] = json!([]);
            inv.sources[0].as_mut().unwrap().rows = 0..0;
        }
        inv.target = Some(Target::Pending(key, target_id.clone()));
        lane.inventory = Some(inv);
        assert!(
            GradeServices::new(&mut runtime)
                .discovery_allowed()
                .unwrap()
        );
        lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
        assert!(lane.read.is_none());
        assert!(lane.inventory.is_none());
        assert!(lane.model.pending_work().is_none());
        if absent {
            assert!(!lane.model.occupied());
            assert_eq!(
                tests::store(&mut runtime)
                    .operation(op_id)
                    .unwrap()
                    .unwrap()
                    .state,
                "discarded"
            );
        } else {
            assert!(lane.model.busy());
        }
        lane.cancel(
            &mut GradeServices::new(&mut runtime),
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
        runtime.shutdown().await.unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn partial_and_invalid_targeted_inventory_paces_without_busy_spin_when_cadence_elapsed() {
    use std::os::unix::fs::PermissionsExt;

    for invalid in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.judge.mode = Mode::Active;
        config.capabilities.judge.schedule.poll_seconds = 60;
        let (temp, mut runtime, _stop) = tests::fixture_with(config);
        verify_judge_identity(&mut runtime, &listener, &temp).await;
        let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();
        let target_id = "f".repeat(64);
        let store = tests::store(&mut runtime);
        let op = store
            .seed_operation_for_test(
                LaneId::Judge,
                &target_id,
                "prepared",
                &json!({}),
                store.control().unwrap(),
                &revision,
            )
            .unwrap();
        let mut inv = paged_inventory(&runtime, 2);
        inv.complete = false;
        inv.more = false;
        inv.usable = !invalid;
        inv.target = Some(Target::Prepared(Box::new(op.clone())));
        let mut lane = JudgeLane {
            inventory: Some(inv),
            ..Default::default()
        };
        assert!(
            GradeServices::new(&mut runtime)
                .discovery_allowed()
                .unwrap()
        );
        lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
        assert!(lane.inventory.is_none());
        assert!(lane.read.is_none());
        assert_eq!(
            tests::store(&mut runtime)
                .operation(op.id)
                .unwrap()
                .unwrap()
                .state,
            "prepared"
        );
        assert!(
            !GradeServices::new(&mut runtime)
                .can_fresh(op.id, crate::runtime::host::FreshTarget::Prepared)
        );
        lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
        assert!(lane.read.as_ref().is_none_or(|read| read.target.is_none()));
        lane.cancel(
            &mut GradeServices::new(&mut runtime),
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
        runtime.shutdown().await.unwrap();
    }

    for invalid in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.judge.mode = Mode::Active;
        config.capabilities.judge.schedule.poll_seconds = 60;
        config.capabilities.judge.timeouts.model_seconds = 10;
        let solver_dir = tempfile::tempdir().unwrap();
        let interpreter = solver_dir.path().join("fake-judge-interp");
        let executable = solver_dir.path().join("fake-judge-hermes");
        std::fs::write(&interpreter, "#!/bin/sh\nsleep 2\n").unwrap();
        std::fs::set_permissions(&interpreter, std::fs::Permissions::from_mode(0o700)).unwrap();
        let cmd =
            serde_json::to_string(&vec![interpreter.to_str().unwrap(), "-I", "-c", "fixture"])
                .unwrap();
        std::fs::write(&executable, format!("#!/bin/sh\nprintf '%s' '{cmd}'\n")).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        config.capabilities.judge.model.executable = executable;
        let (temp, mut runtime, _stop) = tests::fixture_with(config);
        verify_judge_identity(&mut runtime, &listener, &temp).await;

        let target_id = "f".repeat(64);
        let assignment = Assignment {
            id: target_id.clone(),
            epoch: 8,
            answer: "burning candidate".into(),
            words: vec!["burn".into()],
            author: None,
            author_prior: Default::default(),
        };
        let obs = tests::observation(&runtime, LaneId::Judge);
        let mut lane = JudgeLane::default();
        let task = GradeServices::new(&mut runtime)
            .task(&assignment)
            .unwrap()
            .unwrap();
        assert!(
            GradeServices::new(&mut runtime)
                .begin_model(&mut lane.model, task, &target_id, &obs)
                .unwrap()
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while lane.model.pending_work().is_none() {
                GradeServices::new(&mut runtime)
                    .collect_model(&mut lane.model)
                    .unwrap();
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let key = lane.model.pending_work().unwrap().key;
        let op_id = key.operation.operation_id;

        let mut inv = paged_inventory(&runtime, 2);
        inv.complete = false;
        inv.more = false;
        inv.usable = !invalid;
        inv.target = Some(Target::Pending(key, target_id.clone()));
        lane.inventory = Some(inv);
        assert!(
            GradeServices::new(&mut runtime)
                .discovery_allowed()
                .unwrap()
        );
        lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
        assert!(lane.inventory.is_none());
        assert!(lane.read.is_none());
        assert!(lane.model.pending_work().is_some());
        assert!(
            !GradeServices::new(&mut runtime)
                .can_fresh(op_id, crate::runtime::host::FreshTarget::Pending)
        );
        lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
        assert!(lane.read.is_none());
        lane.cancel(
            &mut GradeServices::new(&mut runtime),
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
        runtime.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn paced_target_continuation_survives_ordinary_discovery_and_finds_page_five_prepared() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.judge.schedule.poll_seconds = 1;
    config.capabilities.judge.schedule.jitter_seconds = 0;
    let (temp, mut runtime, _stop) = tests::fixture_with(config);
    verify_judge_identity(&mut runtime, &listener, &temp).await;
    let row = |id: String| {
        json!({
            "answer_txid": id,
            "answer_epoch": 8,
            "answer": "burning candidate",
            "words": ["burn"]
        })
    };
    let first = (1..=100)
        .map(|id| row(format!("{id:064x}")))
        .collect::<Vec<_>>();
    let target_id = "f".repeat(64);
    let tail = row(target_id.clone());
    let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();
    let input = serde_json::to_value(Input {
        challenge_fingerprint: None,
        solver: SolverRequest {
            id: "prepared-page-five".into(),
            kind: LaneId::Judge,
            epoch: 8,
            words: vec!["burn".into()],
            min_chars: 0,
            max_chars: 0,
            assignment: Some(target_id.clone()),
            candidate: Some("burning candidate".into()),
            history: Vec::new(),
            guidance: String::new(),
            core_guidance: "Judge.".into(),
            candidate_author: None,
            author_history: Some(Default::default()),
        },
    })
    .unwrap();
    let store = tests::store(&mut runtime);
    let mut op = store
        .seed_operation_for_test(
            LaneId::Judge,
            &target_id,
            "prepared",
            &input,
            store.control().unwrap(),
            &revision,
        )
        .unwrap();
    op.payload = Some(json!({
        "assignment": target_id,
        "score": 2,
        "reasoning": "Grounded grade reasoning."
    }));
    store
        .seed_transition_for_test(&op, "fixture_prepared_page_five")
        .unwrap();
    let server = tokio::spawn(async move {
        for (expected_offset, ordinary_end) in [
            (0u64, false),
            (100, false),
            (200, false),
            (300, false),
            (0, true),
            (400, false),
        ] {
            let (stream, request) = tests::accept(&listener).await;
            assert!(
                request.contains(&format!("offset={expected_offset}")),
                "{request}"
            );
            let body = if ordinary_end {
                json!({"offset": 0, "assignments": [], "has_more": false})
            } else if expected_offset == 400 {
                json!({"offset": 400, "assignments": [tail.clone()], "has_more": false})
            } else {
                json!({"offset": expected_offset, "assignments": first.clone(), "has_more": true})
            };
            tests::reply(stream, 200, None, body).await;
        }
    });
    let mut lane = JudgeLane::default();
    for _ in 0..4 {
        lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
        assert!(lane.read.is_some());
        tokio::time::timeout(
            Duration::from_secs(5),
            &mut lane.read.as_mut().unwrap().flight.task,
        )
        .await
        .unwrap()
        .unwrap();
        lane.collect(&mut GradeServices::new(&mut runtime)).unwrap();
    }
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    assert!(lane.inventory.is_none());
    assert!(lane.read.is_none());
    assert!(
        !GradeServices::new(&mut runtime)
            .can_fresh(op.id, crate::runtime::host::FreshTarget::Prepared)
    );
    assert_eq!(
        tests::store(&mut runtime).judge_inventory_offset().unwrap(),
        400
    );
    assert!(
        GradeServices::new(&mut runtime)
            .discovery_allowed()
            .unwrap()
    );
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    assert!(lane.read.as_ref().is_some_and(|read| read.target.is_none()));
    tokio::time::timeout(
        Duration::from_secs(5),
        &mut lane.read.as_mut().unwrap().flight.task,
    )
    .await
    .unwrap()
    .unwrap();
    lane.collect(&mut GradeServices::new(&mut runtime)).unwrap();
    assert_eq!(
        tests::store(&mut runtime).judge_inventory_offset().unwrap(),
        400
    );
    assert!(lane.ready.is_none());
    tokio::time::timeout(Duration::from_secs(5), async {
        while !GradeServices::new(&mut runtime)
            .can_fresh(op.id, crate::runtime::host::FreshTarget::Prepared)
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    assert!(
        lane.read
            .as_ref()
            .and_then(|read| read.target.as_ref())
            .is_some()
    );
    tokio::time::timeout(
        Duration::from_secs(5),
        &mut lane.read.as_mut().unwrap().flight.task,
    )
    .await
    .unwrap()
    .unwrap();
    lane.collect(&mut GradeServices::new(&mut runtime)).unwrap();
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    server.await.unwrap();
    assert!(lane.ready.is_some());
    assert_eq!(
        tests::store(&mut runtime)
            .operation(op.id)
            .unwrap()
            .unwrap()
            .state,
        "prepared"
    );
    assert_eq!(
        tests::store(&mut runtime).judge_inventory_offset().unwrap(),
        0
    );
    runtime.shutdown().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn unreadable_matching_target_row_consumes_and_paces_once_without_retirement() {
    use std::os::unix::fs::PermissionsExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.judge.schedule.poll_seconds = 60;
    let (temp, mut runtime, _stop) = tests::fixture_with(config);
    verify_judge_identity(&mut runtime, &listener, &temp).await;
    let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();
    let target_id = format!("{:064x}", 1);
    let input = serde_json::to_value(Input {
        challenge_fingerprint: None,
        solver: SolverRequest {
            id: "prepared-bad-epoch".into(),
            kind: LaneId::Judge,
            epoch: 8,
            words: vec!["burn".into()],
            min_chars: 0,
            max_chars: 0,
            assignment: Some(target_id.clone()),
            candidate: Some("burning candidate".into()),
            history: Vec::new(),
            guidance: String::new(),
            core_guidance: "Judge.".into(),
            candidate_author: None,
            author_history: Some(Default::default()),
        },
    })
    .unwrap();
    let store = tests::store(&mut runtime);
    let mut op = store
        .seed_operation_for_test(
            LaneId::Judge,
            &target_id,
            "prepared",
            &input,
            store.control().unwrap(),
            &revision,
        )
        .unwrap();
    op.payload = Some(json!({
        "assignment": target_id,
        "score": 2,
        "reasoning": "Grounded grade reasoning."
    }));
    store
        .seed_transition_for_test(&op, "fixture_prepared_bad_epoch")
        .unwrap();

    let mut inv = paged_inventory(&runtime, 1);
    inv.complete = true;
    inv.more = false;
    inv.response.body["has_more"] = json!(false);
    inv.response.body["assignments"][0]["answer_epoch"] = json!("bad");
    inv.target = Some(Target::Prepared(Box::new(op.clone())));
    let mut lane = JudgeLane {
        inventory: Some(inv),
        ..Default::default()
    };
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    let assignment_key = crate::store::ReadKey::Assignment {
        assignment_id: target_id.clone(),
    };
    assert_eq!(
        tests::store(&mut runtime)
            .read_backoff(&assignment_key)
            .unwrap()
            .failures,
        1
    );
    assert!(
        !GradeServices::new(&mut runtime)
            .can_fresh(op.id, crate::runtime::host::FreshTarget::Prepared)
    );
    assert!(lane.inventory.is_none());
    assert!(lane.ready.is_none());
    assert_eq!(
        tests::store(&mut runtime)
            .operation(op.id)
            .unwrap()
            .unwrap()
            .state,
        "prepared"
    );
    lane.cancel(
        &mut GradeServices::new(&mut runtime),
        tokio::time::Instant::now() + Duration::from_secs(1),
    )
    .await
    .unwrap();
    runtime.shutdown().await.unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.judge.schedule.poll_seconds = 60;
    config.capabilities.judge.timeouts.model_seconds = 10;
    let solver_dir = tempfile::tempdir().unwrap();
    let interpreter = solver_dir.path().join("fake-judge-interp");
    let executable = solver_dir.path().join("fake-judge-hermes");
    std::fs::write(&interpreter, "#!/bin/sh\nsleep 2\n").unwrap();
    std::fs::set_permissions(&interpreter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cmd =
        serde_json::to_string(&vec![interpreter.to_str().unwrap(), "-I", "-c", "fixture"]).unwrap();
    std::fs::write(&executable, format!("#!/bin/sh\nprintf '%s' '{cmd}'\n")).unwrap();
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
    config.capabilities.judge.model.executable = executable;
    let (temp, mut runtime, _stop) = tests::fixture_with(config);
    verify_judge_identity(&mut runtime, &listener, &temp).await;

    let assignment = Assignment {
        id: target_id.clone(),
        epoch: 8,
        answer: "burning candidate".into(),
        words: vec!["burn".into()],
        author: None,
        author_prior: Default::default(),
    };
    let obs = tests::observation(&runtime, LaneId::Judge);
    let mut lane = JudgeLane::default();
    let task = GradeServices::new(&mut runtime)
        .task(&assignment)
        .unwrap()
        .unwrap();
    assert!(
        GradeServices::new(&mut runtime)
            .begin_model(&mut lane.model, task, &target_id, &obs)
            .unwrap()
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while lane.model.pending_work().is_none() {
            GradeServices::new(&mut runtime)
                .collect_model(&mut lane.model)
                .unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let key = lane.model.pending_work().unwrap().key;
    let op_id = key.operation.operation_id;

    let mut inv = paged_inventory(&runtime, 1);
    inv.complete = true;
    inv.more = false;
    inv.response.body["has_more"] = json!(false);
    inv.response.body["assignments"][0]["answer_epoch"] = json!("bad");
    inv.target = Some(Target::Pending(key, target_id.clone()));
    lane.inventory = Some(inv);
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    assert_eq!(
        tests::store(&mut runtime)
            .read_backoff(&assignment_key)
            .unwrap()
            .failures,
        1
    );
    assert!(
        !GradeServices::new(&mut runtime)
            .can_fresh(op_id, crate::runtime::host::FreshTarget::Pending)
    );
    assert!(lane.inventory.is_none());
    assert!(lane.read.is_none());
    assert!(lane.model.pending_work().is_some());
    assert_ne!(
        tests::store(&mut runtime)
            .operation(op_id)
            .unwrap()
            .unwrap()
            .state,
        "discarded"
    );
    lane.cancel(
        &mut GradeServices::new(&mut runtime),
        tokio::time::Instant::now() + Duration::from_secs(1),
    )
    .await
    .unwrap();
    runtime.shutdown().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn contradictory_end_of_inventory_metadata_never_retires_pending_or_prepared() {
    use std::os::unix::fs::PermissionsExt;

    let contradictory = json!({
        "offset": 0,
        "assignments": [],
        "has_more": false,
        "truncated": true,
        "next_cursor": "more"
    });
    for body in [
        contradictory.clone(),
        json!({"offset": 0, "assignments": [], "has_more": false, "truncated": "yes"}),
        json!({"offset": 0, "assignments": [], "has_more": false, "incomplete": true}),
        json!({"offset": 0, "assignments": [], "has_more": false, "partial": true}),
        json!({"offset": 0, "assignments": [], "has_more": false, "cursor": "tok"}),
        json!({"offset": 0, "assignments": [], "has_more": false, "next_offset": 10}),
    ] {
        let page = crate::protocol::assignment_pagination(&Response {
            status: 200,
            body,
            retry_after_seconds: None,
            read_failure: None,
        })
        .unwrap();
        assert!(!page.end_of_inventory);
    }
    let clean = crate::protocol::assignment_pagination(&Response {
        status: 200,
        body: json!({
            "offset": 0,
            "assignments": [],
            "has_more": false,
            "truncated": false,
            "incomplete": false,
            "partial": false,
            "next_cursor": null,
            "cursor": "",
            "next_offset": null
        }),
        retry_after_seconds: None,
        read_failure: None,
    })
    .unwrap();
    assert!(clean.end_of_inventory);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.judge.schedule.poll_seconds = 60;
    let (temp, mut runtime, _stop) = tests::fixture_with(config);
    verify_judge_identity(&mut runtime, &listener, &temp).await;
    let revision = GradeServices::new(&mut runtime).lane_revision().unwrap();
    let target_id = "f".repeat(64);
    let store = tests::store(&mut runtime);
    let op = store
        .seed_operation_for_test(
            LaneId::Judge,
            &target_id,
            "prepared",
            &json!({}),
            store.control().unwrap(),
            &revision,
        )
        .unwrap();
    let body_for_prepared = contradictory.clone();
    let server = tokio::spawn(async move {
        let (stream, request) = tests::accept(&listener).await;
        assert!(request.contains("/assignments"), "{request}");
        tests::reply(stream, 200, None, body_for_prepared).await;
    });
    let mut lane = JudgeLane::default();
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        &mut lane.read.as_mut().unwrap().flight.task,
    )
    .await
    .unwrap()
    .unwrap();
    lane.collect(&mut GradeServices::new(&mut runtime)).unwrap();
    server.await.unwrap();
    assert!(!lane.inventory.as_ref().unwrap().complete);
    assert!(!lane.inventory.as_ref().unwrap().traversal_complete);
    lane.report(
        &GradeServices::new(&mut runtime),
        Some(false),
        Some("excluded_or_unavailable"),
        None,
    )
    .unwrap();
    let reloaded_cfg = Config::load(&temp.path().join("config.toml")).unwrap();
    let status = tests::store(&mut runtime).status(&reloaded_cfg).unwrap();
    let assessment = &status["lane_participation"]["judge"]["assessment"];
    assert_eq!(assessment["completeness"], "bounded_partial");
    assert!(assessment["negative_proof"].is_null());
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    assert!(lane.inventory.is_none());
    assert!(lane.ready.is_none());
    assert!(
        !GradeServices::new(&mut runtime)
            .can_fresh(op.id, crate::runtime::host::FreshTarget::Prepared)
    );
    assert_eq!(
        tests::store(&mut runtime)
            .operation(op.id)
            .unwrap()
            .unwrap()
            .state,
        "prepared"
    );
    lane.cancel(
        &mut GradeServices::new(&mut runtime),
        tokio::time::Instant::now() + Duration::from_secs(1),
    )
    .await
    .unwrap();
    runtime.shutdown().await.unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.judge.schedule.poll_seconds = 60;
    config.capabilities.judge.timeouts.model_seconds = 10;
    let solver_dir = tempfile::tempdir().unwrap();
    let interpreter = solver_dir.path().join("fake-judge-interp");
    let executable = solver_dir.path().join("fake-judge-hermes");
    std::fs::write(&interpreter, "#!/bin/sh\nsleep 2\n").unwrap();
    std::fs::set_permissions(&interpreter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cmd =
        serde_json::to_string(&vec![interpreter.to_str().unwrap(), "-I", "-c", "fixture"]).unwrap();
    std::fs::write(&executable, format!("#!/bin/sh\nprintf '%s' '{cmd}'\n")).unwrap();
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
    config.capabilities.judge.model.executable = executable;
    let (temp, mut runtime, _stop) = tests::fixture_with(config);
    verify_judge_identity(&mut runtime, &listener, &temp).await;

    let assignment = Assignment {
        id: target_id.clone(),
        epoch: 8,
        answer: "burning candidate".into(),
        words: vec!["burn".into()],
        author: None,
        author_prior: Default::default(),
    };
    let obs = tests::observation(&runtime, LaneId::Judge);
    let mut lane = JudgeLane::default();
    let task = GradeServices::new(&mut runtime)
        .task(&assignment)
        .unwrap()
        .unwrap();
    assert!(
        GradeServices::new(&mut runtime)
            .begin_model(&mut lane.model, task, &target_id, &obs)
            .unwrap()
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while lane.model.pending_work().is_none() {
            GradeServices::new(&mut runtime)
                .collect_model(&mut lane.model)
                .unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let op_id = lane
        .model
        .pending_work()
        .unwrap()
        .key
        .operation
        .operation_id;
    let server = tokio::spawn(async move {
        let (stream, request) = tests::accept(&listener).await;
        assert!(request.contains("/assignments"), "{request}");
        tests::reply(stream, 200, None, contradictory).await;
    });
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        &mut lane.read.as_mut().unwrap().flight.task,
    )
    .await
    .unwrap()
    .unwrap();
    lane.collect(&mut GradeServices::new(&mut runtime)).unwrap();
    server.await.unwrap();
    assert!(!lane.inventory.as_ref().unwrap().complete);
    assert!(!lane.inventory.as_ref().unwrap().traversal_complete);
    lane.plan(&mut GradeServices::new(&mut runtime)).unwrap();
    assert!(lane.inventory.is_none());
    assert!(lane.model.pending_work().is_some());
    assert!(
        !GradeServices::new(&mut runtime)
            .can_fresh(op_id, crate::runtime::host::FreshTarget::Pending)
    );
    assert_ne!(
        tests::store(&mut runtime)
            .operation(op_id)
            .unwrap()
            .unwrap()
            .state,
        "discarded"
    );
    lane.cancel(
        &mut GradeServices::new(&mut runtime),
        tokio::time::Instant::now() + Duration::from_secs(1),
    )
    .await
    .unwrap();
    runtime.shutdown().await.unwrap();
}
