use super::*;

fn fixture() -> (tempfile::TempDir, Config, Store) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    config.capabilities.judge.schedule.retry_seconds = 10;
    config.capabilities.judge.schedule.backoff_max_seconds = 50;
    config.capabilities.judge.schedule.jitter_seconds = 0;
    let store = Store::open(&config).unwrap();
    (dir, config, store)
}

fn seed(store: &Store, lane: LaneId, id: i64, missing: bool) -> ReadKey {
    store.db.execute(
        "INSERT INTO operations(id,kind,work_key,state,request,job_id,generation,revision,created_at,updated_at,binding_revision)
        VALUES (?1,?2,?3,'unknown','{}',?4,0,'test',0,0,1)",
        params![id, lane.as_str(), format!("work-{id}"), format!("job-{id}")],
    ).unwrap();
    let key = ReadKey::Operation {
        operation_id: id,
        binding_revision: 1,
        phase: ReadPhase::Job,
    };
    assert!(store.ensure_read_row(&key).unwrap());
    if missing {
        store.db.execute(
            "UPDATE read_state SET failures=2,status=404,failure_category='not_found' WHERE operation_id=?1",
            [id],
        ).unwrap();
    }
    key
}

#[test]
fn inspection_reports_only_recorded_binding_checks_not_reservations_or_cancellation() {
    for phase in [ReadPhase::Job, ReadPhase::Receipt] {
        for completed in [false, true] {
            let (_dir, config, store) = fixture();
            let mut key = seed(&store, LaneId::Judge, 1, false);
            if phase == ReadPhase::Receipt {
                store
                    .db
                    .execute(
                        "UPDATE operations SET txid=?1,binding_revision=2 WHERE id=1",
                        ["a".repeat(64)],
                    )
                    .unwrap();
                key = ReadKey::Operation {
                    operation_id: 1,
                    binding_revision: 2,
                    phase,
                };
            }
            store.set_authority_epoch(7).unwrap();
            let at = now();
            let inspect = || {
                store
                    .operation_inspection(&config, &[1], now())
                    .unwrap()
                    .remove(0)
            };
            assert_eq!(
                inspect().reconciliation["last_check_source"],
                "not_recorded"
            );
            assert!(
                store
                    .reconciliation_claim_at_stamped(
                        &config,
                        LaneId::Judge,
                        &key,
                        at,
                        None,
                        Some((7, 1)),
                    )
                    .unwrap()
            );
            assert_eq!(
                inspect().reconciliation["last_check_source"],
                "not_recorded"
            );
            if completed {
                assert!(
                    store
                        .finish_reconciliation_read(
                            &key,
                            (7, 1),
                            ReconciliationReadCompletion {
                                status: Some(404),
                                category: None,
                                complete: true,
                                usable: false,
                            },
                            &[],
                        )
                        .unwrap()
                );
                let checked = inspect();
                assert_eq!(checked.reconciliation["last_status"], 404);
                assert!(
                    checked.reconciliation["last_actual_check_at"]
                        .as_i64()
                        .is_some()
                );
                assert_eq!(
                    checked.reconciliation["last_check_source"],
                    if phase == ReadPhase::Job {
                        "bound_job"
                    } else {
                        "bound_receipt"
                    },
                );
            } else {
                assert!(store.cancel_reconciliation_read(&key, 7, 1).unwrap());
                assert_eq!(
                    inspect().reconciliation["last_check_source"],
                    "not_recorded"
                );
            }
        }
    }
}

fn start_candidates(store: &Store, config: &Config, at: i64) -> Vec<(i64, bool)> {
    let candidates = store
        .reconciliation_selection(config, LaneId::Judge, at)
        .unwrap()
        .into_iter()
        .map(|(id, service)| (id, Some(service)))
        .collect();
    start_claims(store, config, at, candidates)
}

fn start_selected(
    store: &Store,
    config: &Config,
    at: i64,
    candidates: Vec<i64>,
) -> Vec<(i64, bool)> {
    start_claims(
        store,
        config,
        at,
        candidates.into_iter().map(|id| (id, None)).collect(),
    )
}

fn start_claims(
    store: &Store,
    config: &Config,
    at: i64,
    candidates: Vec<(i64, Option<ReconciliationService>)>,
) -> Vec<(i64, bool)> {
    assert!(candidates.len() <= 2);
    let mut started = Vec::new();
    // Keep both reads in flight until the captured batch has been launched,
    // exactly as Recovery::plan does before collecting any completion.
    for (candidate, service) in candidates {
        let op = store.operation(candidate).unwrap().unwrap();
        let key = Store::operation_read_key(&op).unwrap();
        assert!(
            store
                .reconciliation_claim_at(config, LaneId::Judge, &key, at, service)
                .unwrap()
        );
        let missing = store
            .db
            .query_row(
                "SELECT COALESCE(status=404 AND failures>=2,0) FROM read_state
            WHERE operation_id=?1 AND binding_revision=?2 AND retired=0",
                params![op.id, op.binding_revision],
                |row| row.get::<_, bool>(0),
            )
            .unwrap();
        started.push((op.id, missing));
    }
    for (id, missing) in &started {
        let op = store.operation(*id).unwrap().unwrap();
        store
            .read_finished(
                &Store::operation_read_key(&op).unwrap(),
                Some(if *missing { 404 } else { 202 }),
                if *missing { Some("not_found") } else { None },
            )
            .unwrap();
    }
    started
}

#[test]
fn reconciliation_traffic_is_bounded_durable_and_independent_of_discovery() {
    let (_dir, config, mut store) = fixture();
    let tx = store.db.unchecked_transaction().unwrap();
    for id in 1..=2000 {
        seed(&store, LaneId::Judge, id, true);
    }
    seed(&store, LaneId::Judge, 2001, false);
    seed(&store, LaneId::Judge, 2002, false);
    let other = seed(&store, LaneId::Answer, 2003, false);
    tx.commit().unwrap();
    let start = now();
    let mut total = 0;
    let mut missing_times = Vec::new();
    for elapsed in 0..=100 {
        let started = start_candidates(&store, &config, start + elapsed);
        total += started.len();
        for (_, missing) in started {
            if missing {
                missing_times.push(start + elapsed);
            }
        }
        if elapsed == 5 {
            drop(store);
            store = Store::open(&config).unwrap();
            store.recover().unwrap();
            assert!(
                store
                    .reconciliation_candidates(&config, LaneId::Judge, start + elapsed)
                    .unwrap()
                    .is_empty()
            );
            assert!(
                store
                    .reconciliation_read_started_at(
                        &config,
                        LaneId::Answer,
                        &other,
                        start + elapsed
                    )
                    .unwrap()
            );
            let discovery = ReadKey::Discovery {
                lane: LaneId::Judge,
                source: DiscoverySource::Assignments,
            };
            assert!(store.read_started(&discovery).unwrap());
            store.cancel_read(&discovery).unwrap();
        }
    }
    assert!(total > 2);
    assert!(total <= 2 * (1 + 100 / 11));
    assert!(missing_times.len() >= 2);
    assert!(
        missing_times
            .windows(2)
            .all(|times| times[1] - times[0] >= 51)
    );
    let retained: i64 = store.db.query_row(
        "SELECT COUNT(*) FROM operations WHERE id<=2000 AND state='unknown' AND job_id IS NOT NULL",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(retained, 2000);
}

#[test]
fn reconciliation_fair_cursors_cannot_be_overtaken_by_new_work() {
    let (_dir, mut config, store) = fixture();
    config.capabilities.judge.schedule.backoff_max_seconds = 10;
    for id in 1..=12 {
        seed(&store, LaneId::Judge, id, id > 6);
    }
    let start = now();
    let mut visited = std::collections::HashSet::new();
    for round in 0..30 {
        let newest = 13 + round;
        seed(&store, LaneId::Judge, newest, false);
        let at = start + round * 11;
        let candidates = store
            .reconciliation_candidates(&config, LaneId::Judge, at)
            .unwrap();
        assert_eq!(candidates[0], newest);
        visited.extend(
            start_candidates(&store, &config, at)
                .into_iter()
                .map(|(id, _)| id),
        );
    }
    for id in 1..=12 {
        assert!(visited.contains(&id), "retained operation {id} was starved");
    }
}

#[test]
fn reconciliation_claim_preserves_floors_and_rejects_stale_bindings() {
    let (_dir, config, store) = fixture();
    let key = seed(&store, LaneId::Judge, 1, false);
    let at = now();
    store.db.execute(
        "UPDATE read_state SET server_not_before=?1,retained_conservative_floor=?2 WHERE operation_id=1",
        params![at + 40, at + 60],
    ).unwrap();
    assert!(
        store
            .reconciliation_candidates(&config, LaneId::Judge, at + 59)
            .unwrap()
            .is_empty()
    );
    assert!(
        !store
            .reconciliation_read_started_at(&config, LaneId::Judge, &key, at + 59)
            .unwrap()
    );
    assert!(
        store
            .reconciliation_read_started_at(&config, LaneId::Judge, &key, at + 60)
            .unwrap()
    );
    store
        .db
        .execute(
            "UPDATE operations SET txid=?1,state='included_pending',binding_revision=2 WHERE id=1",
            ["a".repeat(64)],
        )
        .unwrap();
    assert!(
        !store
            .reconciliation_read_started_at(&config, LaneId::Judge, &key, at + 100)
            .unwrap()
    );
    store
        .read_finished(&key, Some(404), Some("not_found"))
        .unwrap();
    let current = store.operation(1).unwrap().unwrap();
    let current_key = Store::operation_read_key(&current).unwrap();
    assert_eq!(current.state, "included_pending");
    assert_eq!(store.read_backoff(&current_key).unwrap().failures, 0);
    assert!(
        store
            .reconciliation_read_started_at(&config, LaneId::Judge, &current_key, at + 100)
            .unwrap()
    );
    let old_floor: i64 = store.db.query_row(
        "SELECT retained_conservative_floor FROM read_state WHERE operation_id=1 AND binding_revision=1",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(old_floor, at + 60);
}

#[test]
fn reconciliation_never_polls_identifierless_work_or_resolves_missing_jobs() {
    let (_dir, config, store) = fixture();
    let missing = seed(&store, LaneId::Judge, 1, true);
    seed(&store, LaneId::Judge, 2, false);
    store
        .db
        .execute("UPDATE operations SET job_id=NULL WHERE id=2", [])
        .unwrap();
    assert!(Store::operation_read_key(&store.operation(2).unwrap().unwrap()).is_none());
    let at = now();
    let candidates = store
        .reconciliation_candidates(&config, LaneId::Judge, at)
        .unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0], 1);
    assert!(
        store
            .reconciliation_read_started_at(&config, LaneId::Judge, &missing, at)
            .unwrap()
    );
    store
        .read_finished(&missing, Some(404), Some("not_found"))
        .unwrap();
    assert!(
        store
            .reconciliation_candidates(&config, LaneId::Judge, at + 50)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .reconciliation_candidates(&config, LaneId::Judge, at + 51)
            .unwrap()[0],
        1
    );
    let retained = store.operation(1).unwrap().unwrap();
    assert_eq!(retained.state, "unknown");
    assert_eq!(retained.job_id.as_deref(), Some("job-1"));
    assert_eq!(retained.binding_revision, 1);
}

#[test]
fn reconciliation_services_older_pending_jobs_ahead_of_missing_history() {
    let (_dir, config, store) = fixture();
    let tx = store.db.unchecked_transaction().unwrap();
    for id in 1..=1000 {
        seed(&store, LaneId::Judge, id, true);
    }
    for id in 1001..=1003 {
        seed(&store, LaneId::Judge, id, false);
    }
    tx.commit().unwrap();
    let start = now();
    let mut serviced = std::collections::HashSet::new();
    for round in 0..3 {
        serviced.extend(
            start_candidates(&store, &config, start + round * 11)
                .into_iter()
                .map(|(id, _)| id),
        );
    }
    assert!((1001..=1003).all(|id| serviced.contains(&id)));
}

#[test]
fn reconciliation_uses_queued_poll_cadence_without_refunding_started_slots() {
    let (_dir, mut config, store) = fixture();
    config.capabilities.judge.schedule.queued_job_polling = Some(crate::config::QueuedJobPolling {
        initial_seconds: 2,
        max_seconds: 20,
    });
    seed(&store, LaneId::Judge, 1, false);
    seed(&store, LaneId::Judge, 2, false);
    let at = now();
    assert_eq!(start_candidates(&store, &config, at).len(), 2);
    config
        .capabilities
        .judge
        .schedule
        .queued_job_polling
        .as_mut()
        .unwrap()
        .initial_seconds = 1;
    assert!(
        store
            .reconciliation_candidates(&config, LaneId::Judge, at + 2)
            .unwrap()
            .is_empty()
    );
    assert_eq!(start_candidates(&store, &config, at + 3).len(), 2);
    assert!(
        store
            .reconciliation_candidates(&config, LaneId::Judge, at + 4)
            .unwrap()
            .is_empty()
    );
    assert_eq!(start_candidates(&store, &config, at + 5).len(), 2);
}

fn measure_sql_work<T>(store: &Store, run: impl FnOnce() -> T) -> (T, u64) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    struct ProgressGuard<'a>(&'a Connection);
    impl Drop for ProgressGuard<'_> {
        fn drop(&mut self) {
            crate::os::sqlite::clear_progress_handler(self.0);
        }
    }
    let steps = Arc::new(AtomicU64::new(0));
    let hook_steps = Arc::clone(&steps);
    let guard = ProgressGuard(&store.db);
    crate::os::sqlite::install_progress_handler(
        &store.db,
        100,
        Box::new(move || {
            hook_steps.fetch_add(100, Ordering::Relaxed);
            false
        }),
    );
    let result = run();
    drop(guard);
    (result, steps.load(Ordering::Relaxed))
}

fn backlog_work(count: i64, missing: bool) -> (u64, u64) {
    let (_dir, config, store) = fixture();
    let at = now();
    let tx = store.db.unchecked_transaction().unwrap();
    for id in 1..=count {
        seed(&store, LaneId::Judge, id, missing);
    }
    if !missing {
        store
            .db
            .execute(
                "UPDATE operations SET next_at=?1 WHERE id%4=0",
                [at + 10_000],
            )
            .unwrap();
        store
            .db
            .execute(
                "UPDATE read_state SET server_not_before=?1 WHERE operation_id%4=1",
                [at + 10_000],
            )
            .unwrap();
        store
            .db
            .execute(
                "UPDATE read_state SET retained_conservative_floor=?1 WHERE operation_id%4=2",
                [at + 10_000],
            )
            .unwrap();
    }
    // Retained resource restrictions must not make every account-scope probe
    // scan unrelated job history, even when no current row can be serviced.
    store.db.execute(
        "INSERT INTO request_restrictions
            (authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
        SELECT ?1,?2,'resource','job:'||job_id,'server_retry_after',?3,0,'fixture','job',1,0
        FROM operations WHERE id%4=3",
        params![
            format!("{}\n{}", config.network.chain, config.network.address),
            reqwest::Url::parse(&config.network.base_url).unwrap().origin().ascii_serialization(),
            if missing { 0 } else { at + 10_000 }
        ],
    ).unwrap();
    tx.commit().unwrap();
    let (candidates, selection_work) = measure_sql_work(&store, || {
        store
            .reconciliation_candidates(&config, LaneId::Judge, at)
            .unwrap()
    });
    assert_eq!(candidates.len(), usize::from(missing));
    let (delay, wake_work) = measure_sql_work(&store, || store.wake_delay(&config, 60).unwrap());
    assert!((1..=10).contains(&delay));
    let cursor = store
        .reconciliation_schedule("reconciliation:judge")
        .unwrap()
        .1;
    assert_eq!(cursor, count - RECONCILIATION_PAGE_SIZE as i64 + 1);
    store
        .reconciliation_candidates(&config, LaneId::Judge, at)
        .unwrap();
    assert_eq!(
        store
            .reconciliation_schedule("reconciliation:judge")
            .unwrap()
            .1,
        cursor - RECONCILIATION_PAGE_SIZE as i64,
        "an empty recent page must advance rather than rescan the head"
    );
    seed(&store, LaneId::Judge, count + 1, false);
    let started = start_candidates(&store, &config, at);
    assert_eq!(started[0], (count + 1, false));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT COUNT(*) FROM operations WHERE state='unknown' AND job_id IS NOT NULL",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        count + 1
    );
    (selection_work, wake_work)
}

#[test]
fn reconciliation_candidate_and_wake_work_do_not_scale_with_ineligible_history() {
    for missing in [true, false] {
        let small = backlog_work(256, missing);
        let large = backlog_work(8192, missing);
        assert!(
            large.0 <= small.0 * 2 + 1000,
            "selection work grew with retained history: {small:?} -> {large:?}"
        );
        assert!(
            large.1 <= small.1 * 2 + 1000,
            "wake work grew with retained history: {small:?} -> {large:?}"
        );
    }
}

#[test]
fn reconciliation_empty_walks_survive_restart_and_find_sparse_due_work() {
    let (_dir, config, mut store) = fixture();
    let at = now();
    let count = RECONCILIATION_PAGE_SIZE as i64 * 6;
    let tx = store.db.unchecked_transaction().unwrap();
    for id in 1..=count {
        seed(&store, LaneId::Judge, id, id == 2);
    }
    store
        .db
        .execute(
            "UPDATE read_state SET server_not_before=?1 WHERE operation_id>2",
            [at + 10_000],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE read_state SET server_not_before=?1 WHERE operation_id=2",
            [at + 100],
        )
        .unwrap();
    tx.commit().unwrap();
    assert!(start_candidates(&store, &config, at).is_empty());
    let cursors = [
        "reconciliation:judge",
        "reconciliation:fair:judge",
        "reconciliation:missing:judge",
    ]
    .map(|name| store.reconciliation_schedule(name).unwrap().1);
    assert_eq!(cursors, [count - RECONCILIATION_PAGE_SIZE as i64 + 1; 3]);
    drop(store);
    store = Store::open(&config).unwrap();
    store.recover().unwrap();
    for (index, name) in [
        "reconciliation:judge",
        "reconciliation:fair:judge",
        "reconciliation:missing:judge",
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            store.reconciliation_schedule(name).unwrap().1,
            cursors[index]
        );
    }
    let mut ordinary_seen = false;
    let mut missing_times = Vec::new();
    for round in 1..=24 {
        let newest = count + round;
        seed(&store, LaneId::Judge, newest, false);
        let time = at + round * 11;
        let started = start_candidates(&store, &config, time);
        assert!(started.contains(&(newest, false)));
        for (id, missing) in started {
            assert!(id <= 2 || id > count, "a future server floor was bypassed");
            ordinary_seen |= id == 1;
            if missing {
                assert_eq!(id, 2);
                assert!(time >= at + 100);
                missing_times.push(time);
            }
        }
    }
    assert!(ordinary_seen, "fresh arrivals starved older eligible work");
    assert!(!missing_times.is_empty(), "sparse missing work was starved");
    assert!(
        missing_times
            .windows(2)
            .all(|times| times[1] - times[0] >= 51)
    );
}

#[test]
fn reconciliation_captured_entry_batch_survives_later_cursor_advancement() {
    let (_dir, config, store) = fixture();
    for id in 1..=4 {
        seed(&store, LaneId::Judge, id, false);
    }
    let at = now();
    let entry = store
        .reconciliation_candidates(&config, LaneId::Judge, at)
        .unwrap();
    assert_eq!(entry, vec![4, 3]);
    seed(&store, LaneId::Judge, 5, false);
    assert_eq!(
        store
            .reconciliation_candidates(&config, LaneId::Judge, at)
            .unwrap()[0],
        5
    );
    assert_eq!(
        start_selected(&store, &config, at, entry),
        vec![(4, false), (3, false)]
    );
    assert!(
        store
            .reconciliation_candidates(&config, LaneId::Judge, at)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn reconciliation_wake_keeps_lane_cadence_slots_and_discovery_independent() {
    let (_dir, mut config, store) = fixture();
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    let at = 1_000_000;
    seed(&store, LaneId::Judge, 1, true);
    store
        .db
        .execute(
            "UPDATE read_state SET server_not_before=?1 WHERE operation_id=1",
            [at + 1000],
        )
        .unwrap();
    assert_eq!(store.wake_delay_at(&config, 60, at).unwrap(), 10);
    store
        .db
        .execute(
            "INSERT INTO schedule(kind,next_at) VALUES('reconciliation:fair:judge',?1)",
            [at + 4],
        )
        .unwrap();
    assert_eq!(store.wake_delay_at(&config, 60, at).unwrap(), 4);
    config.capabilities.judge.mode = Mode::Active;
    let discovery = ReadKey::Discovery {
        lane: LaneId::Judge,
        source: DiscoverySource::Assignments,
    };
    assert!(store.ensure_read_row(&discovery).unwrap());
    store
        .db
        .execute(
            "UPDATE read_state SET local_next_at=?1 WHERE owner='judge' AND purpose='discovery'",
            [at + 2],
        )
        .unwrap();
    assert_eq!(store.wake_delay_at(&config, 60, at).unwrap(), 2);
    assert_eq!(store.wake_delay_at(&config, 1, at).unwrap(), 1);
}

#[test]
fn reconciliation_recent_pending_work_keeps_service_while_ordinary_walk_advances() {
    let (_dir, config, store) = fixture();
    let count = RECONCILIATION_PAGE_SIZE as i64 * 4;
    let tx = store.db.unchecked_transaction().unwrap();
    for id in 1..=count {
        seed(&store, LaneId::Judge, id, false);
    }
    tx.commit().unwrap();
    let at = now();
    for round in 0..3 {
        let started = start_candidates(&store, &config, at + round * 11);
        assert_eq!(started, vec![(count, false), (count - round - 1, false)]);
    }
}

#[test]
fn reconciliation_selection_retains_unclaimed_candidates_across_restart() {
    let (_dir, config, mut store) = fixture();
    for id in 1..=5 {
        seed(&store, LaneId::Judge, id, id <= 2);
    }
    let at = now();
    let selected = store
        .reconciliation_selection(&config, LaneId::Judge, at)
        .unwrap();
    assert_eq!(
        selected,
        vec![
            (5, ReconciliationService::Recent),
            (2, ReconciliationService::Missing),
        ]
    );
    let cursors = ["reconciliation:fair:judge", "reconciliation:missing:judge"]
        .map(|name| store.reconciliation_schedule(name).unwrap());
    for _ in 0..4 {
        assert_eq!(
            store
                .reconciliation_selection(&config, LaneId::Judge, at)
                .unwrap(),
            selected
        );
        assert_eq!(
            ["reconciliation:fair:judge", "reconciliation:missing:judge"]
                .map(|name| store.reconciliation_schedule(name).unwrap()),
            cursors
        );
    }
    drop(store);
    store = Store::open(&config).unwrap();
    store.recover().unwrap();
    assert_eq!(
        store
            .reconciliation_selection(&config, LaneId::Judge, at)
            .unwrap(),
        selected
    );
    assert_eq!(
        start_candidates(&store, &config, at),
        vec![(5, false), (2, true)]
    );
    assert_eq!(
        store
            .reconciliation_schedule("reconciliation:fair:judge")
            .unwrap(),
        (at + 11, 5, true)
    );
    assert_eq!(
        store
            .reconciliation_schedule("reconciliation:missing:judge")
            .unwrap(),
        (at + 51, 2, false)
    );
}

#[test]
fn reconciliation_failed_claim_preserves_cursor_and_service_until_actual_claim() {
    let (_dir, config, mut store) = fixture();
    seed(&store, LaneId::Judge, 1, true);
    let ordinary = seed(&store, LaneId::Judge, 2, false);
    let recent = seed(&store, LaneId::Judge, 3, false);
    let at = now();
    // Missing is not due yet, so the second selected candidate is ordinary.
    store
        .db
        .execute(
            "INSERT INTO schedule(kind,next_at) VALUES('reconciliation:missing:judge',?1)",
            [at + 50],
        )
        .unwrap();
    assert_eq!(
        store
            .reconciliation_selection(&config, LaneId::Judge, at)
            .unwrap(),
        vec![
            (3, ReconciliationService::Recent),
            (2, ReconciliationService::Fair)
        ]
    );
    assert!(
        store
            .reconciliation_claim_at(
                &config,
                LaneId::Judge,
                &recent,
                at,
                Some(ReconciliationService::Recent)
            )
            .unwrap()
    );
    // A concurrent reservation wins after selection, before Recovery can claim.
    assert!(store.read_started(&ordinary).unwrap());
    let fair = store
        .reconciliation_schedule("reconciliation:fair:judge")
        .unwrap();
    assert!(
        !store
            .reconciliation_claim_at(
                &config,
                LaneId::Judge,
                &ordinary,
                at,
                Some(ReconciliationService::Fair)
            )
            .unwrap()
    );
    assert_eq!(
        store
            .reconciliation_schedule("reconciliation:fair:judge")
            .unwrap(),
        fair
    );
    store.cancel_read(&ordinary).unwrap();
    store.cancel_read(&recent).unwrap();
    drop(store);
    store = Store::open(&config).unwrap();
    store.recover().unwrap();
    seed(&store, LaneId::Judge, 4, false);
    assert_eq!(
        store
            .reconciliation_selection(&config, LaneId::Judge, at + 11)
            .unwrap(),
        vec![
            (2, ReconciliationService::Fair),
            (4, ReconciliationService::Recent)
        ]
    );
    assert!(
        store
            .reconciliation_claim_at(
                &config,
                LaneId::Judge,
                &ordinary,
                at + 11,
                Some(ReconciliationService::Fair)
            )
            .unwrap()
    );
    assert_eq!(
        store
            .reconciliation_schedule("reconciliation:fair:judge")
            .unwrap(),
        (at + 22, 2, false)
    );
    assert_eq!(
        store
            .reconciliation_schedule("reconciliation:judge")
            .unwrap()
            .0,
        at + 11,
        "a fair claim must not spend the recent service floor"
    );
    assert_eq!(
        store
            .reconciliation_schedule("reconciliation:missing:judge")
            .unwrap()
            .0,
        at + 50
    );
    store.cancel_read(&ordinary).unwrap();
    drop(store);
    store = Store::open(&config).unwrap();
    store.recover().unwrap();
    assert!(
        !store
            .reconciliation_claim_at(
                &config,
                LaneId::Judge,
                &ordinary,
                at + 21,
                Some(ReconciliationService::Fair)
            )
            .unwrap()
    );
    let missing = Store::operation_read_key(&store.operation(1).unwrap().unwrap()).unwrap();
    assert!(
        !store
            .reconciliation_claim_at(
                &config,
                LaneId::Judge,
                &missing,
                at + 49,
                Some(ReconciliationService::Missing)
            )
            .unwrap()
    );
}

#[test]
fn discovery_refresh_clamps_only_successful_cadence_and_preserves_durable_floors() {
    let (_dir, mut config, mut store) = fixture();
    config.capabilities.judge.schedule.poll_seconds = 120;
    config.capabilities.judge.schedule.jitter_seconds = 30;
    config
        .capabilities
        .judge
        .schedule
        .observation_max_age_seconds = 120;
    let key = ReadKey::Discovery {
        lane: LaneId::Judge,
        source: DiscoverySource::Assignments,
    };
    store.reset_read(&key).unwrap();
    let at = 1_000_000;
    store.defer_until(LaneId::Judge, at + 150).unwrap();
    store
        .db
        .execute(
            "UPDATE read_state SET last_success_at=?1 WHERE owner='judge' AND purpose='discovery'",
            [at],
        )
        .unwrap();
    let next = |store: &Store| {
        store
            .discovery_next_at(&config, LaneId::Judge, &store.read_backoff(&key).unwrap())
            .unwrap()
    };
    // Ordinary ceiling at defaults (120/120/30, idle_extension=15 -> E(90)=14) is 104s -> clamped to at + 105.
    assert_eq!(next(&store), at + 105);
    store.db.execute(
        "UPDATE read_state SET local_next_at=?1,server_not_before=?2,retained_conservative_floor=?3
        WHERE owner='judge' AND purpose='discovery'",
        params![at + 110, at + 120, at + 130],
    ).unwrap();
    assert_eq!(next(&store), at + 130);
    drop(store);
    store = Store::open(&config).unwrap();
    store.recover().unwrap();
    store.reschedule_all_reads(&config).unwrap();
    assert_eq!(next(&store), at + 130);
    store
        .db
        .execute(
            "UPDATE read_state SET failures=1,local_next_at=?1
        WHERE owner='judge' AND purpose='discovery'",
            [at + 200],
        )
        .unwrap();
    assert_eq!(next(&store), at + 200);
    let success: i64 = store
        .db
        .query_row(
            "SELECT last_success_at FROM read_state WHERE owner='judge' AND purpose='discovery'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        success, at,
        "a timing calculation must not renew observation evidence"
    );
}

#[test]
fn reconciliation_streak_requires_consecutive_complete_fenced_responses() {
    let (_dir, config, store) = fixture();
    let key = seed(&store, LaneId::Judge, 1, false);
    store.set_authority_epoch(7).unwrap();
    let at = now();
    let claim = |sequence, at| {
        store
            .db
            .execute(
                "DELETE FROM schedule WHERE kind LIKE 'reconciliation:%'",
                [],
            )
            .unwrap();
        assert!(
            store
                .reconciliation_claim_at_stamped(
                    &config,
                    LaneId::Judge,
                    &key,
                    at,
                    None,
                    Some((7, sequence))
                )
                .unwrap()
        );
    };
    let count = || {
        store
            .reconciliation_provenance(1, 1)
            .unwrap()
            .unwrap()
            .consecutive_404
    };
    claim(1, at);
    assert!(
        store
            .finish_reconciliation_read(
                &key,
                (7, 1),
                ReconciliationReadCompletion {
                    status: Some(404),
                    category: Some("not_found"),
                    complete: true,
                    usable: false,
                },
                &[],
            )
            .unwrap()
    );
    assert_eq!(count(), 1);
    claim(2, at + 1);
    assert!(
        !store
            .finish_reconciliation_read(
                &key,
                (7, 1),
                ReconciliationReadCompletion {
                    status: Some(202),
                    category: None,
                    complete: true,
                    usable: true,
                },
                &[],
            )
            .unwrap()
    );
    assert!(!store.cancel_reconciliation_read(&key, 7, 1).unwrap());
    store
        .read_finished(&key, Some(404), Some("not_found"))
        .unwrap();
    assert!(
        store.has_stamped_operation_read(&key).unwrap(),
        "legacy completion cannot consume a tracked flight"
    );
    assert!(
        store
            .finish_reconciliation_read(
                &key,
                (7, 2),
                ReconciliationReadCompletion {
                    status: Some(404),
                    category: None,
                    complete: true,
                    usable: false,
                },
                &[],
            )
            .unwrap()
    );
    assert_eq!(count(), 2);
    assert!(
        !store
            .finish_reconciliation_read(
                &key,
                (7, 2),
                ReconciliationReadCompletion {
                    status: Some(202),
                    category: None,
                    complete: true,
                    usable: true,
                },
                &[],
            )
            .unwrap()
    );
    assert_eq!(count(), 2);
    for (sequence, status, complete, category) in [
        (3, Some(202), true, None),
        (4, Some(404), false, None),
        (5, Some(404), true, Some("malformed_json")),
        (6, None, false, Some("transport")),
    ] {
        claim(sequence, at + sequence as i64);
        let usable = complete && status == Some(202) && category.is_none();
        store
            .finish_reconciliation_read(
                &key,
                (7, sequence),
                ReconciliationReadCompletion {
                    status,
                    category,
                    complete,
                    usable,
                },
                &[],
            )
            .unwrap();
        assert_eq!(count(), 0);
    }
    claim(7, at + 7);
    store
        .finish_reconciliation_read(
            &key,
            (7, 7),
            ReconciliationReadCompletion {
                status: Some(404),
                category: None,
                complete: true,
                usable: false,
            },
            &[],
        )
        .unwrap();
    claim(8, at + 8);
    store.cancel_reconciliation_read(&key, 7, 8).unwrap();
    assert_eq!(count(), 0);
    claim(9, at + 9);
    store.set_authority_epoch(8).unwrap();
    assert!(
        !store
            .finish_reconciliation_read(
                &key,
                (7, 9),
                ReconciliationReadCompletion {
                    status: Some(404),
                    category: None,
                    complete: true,
                    usable: false,
                },
                &[],
            )
            .unwrap()
    );
    assert!(!store.cancel_reconciliation_read(&key, 7, 9).unwrap());
    assert_eq!(count(), 0, "superseded authority never contributes a miss");
    let p = store.reconciliation_provenance(1, 1).unwrap().unwrap();
    assert_eq!(p.bound_since, None);
    assert_eq!(
        p.first_observed_at, at,
        "legacy binding age starts only on upgraded observation"
    );
}

#[test]
fn operation_flights_fence_receipt_and_job_stale_completion_cancellation_and_authority() {
    for phase in [ReadPhase::Job, ReadPhase::Receipt] {
        let (_dir, config, store) = fixture();
        seed(&store, LaneId::Judge, 1, false);
        if phase == ReadPhase::Receipt {
            store
                .db
                .execute(
                    "UPDATE operations SET txid='receipt-binding' WHERE id=1",
                    [],
                )
                .unwrap();
            store
                .db
                .execute("DELETE FROM read_state WHERE operation_id=1", [])
                .unwrap();
        }
        let key = ReadKey::Operation {
            operation_id: 1,
            binding_revision: 1,
            phase,
        };
        store.set_authority_epoch(7).unwrap();
        let at = now();
        let claim = |epoch, sequence, offset| {
            assert!(
                store
                    .reconciliation_claim_at_stamped(
                        &config,
                        LaneId::Judge,
                        &key,
                        at + offset,
                        None,
                        Some((epoch, sequence)),
                    )
                    .unwrap(),
                "{phase:?}: claim {epoch}/{sequence}"
            );
        };
        let in_flight = || {
            store
                .db
                .query_row(
                    "SELECT in_flight FROM read_state WHERE operation_id=1 AND retired=0",
                    [],
                    |r| r.get::<_, bool>(0),
                )
                .unwrap()
        };
        let evidence = || {
            store
                .db
                .query_row(
                    "SELECT json_array(r.started_at,r.finished_at,r.status,r.failure_category,
                r.failures,r.local_next_at,r.server_not_before,r.retained_conservative_floor,
                r.last_http_success_at,r.last_success_at,o.state,o.next_at,o.binding_revision)
             FROM read_state r JOIN operations o ON o.id=r.operation_id
             WHERE r.operation_id=1 AND r.retired=0",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .unwrap()
        };
        claim(7, 1, 0);
        assert!(store.cancel_reconciliation_read(&key, 7, 1).unwrap());
        claim(7, 2, 100_000);
        let b = evidence();
        assert!(
            !store
                .finish_reconciliation_read(
                    &key,
                    (7, 1),
                    ReconciliationReadCompletion {
                        status: Some(401),
                        category: Some("unauthorized"),
                        complete: true,
                        usable: false,
                    },
                    &[],
                )
                .unwrap()
        );
        assert!(!store.cancel_reconciliation_read(&key, 7, 1).unwrap());
        store
            .read_finished(&key, Some(401), Some("unauthorized"))
            .unwrap();
        store.cancel_read(&key).unwrap();
        assert!(in_flight(), "{phase:?}: stale A cannot consume B");
        assert_eq!(
            evidence(),
            b,
            "{phase:?}: stale A cannot change B evidence or floors"
        );
        assert!(
            store
                .finish_reconciliation_read(
                    &key,
                    (7, 2),
                    ReconciliationReadCompletion {
                        status: Some(404),
                        category: None,
                        complete: true,
                        usable: false,
                    },
                    &[],
                )
                .unwrap()
        );
        let completed = evidence();
        assert!(
            !store
                .finish_reconciliation_read(
                    &key,
                    (7, 2),
                    ReconciliationReadCompletion {
                        status: Some(202),
                        category: None,
                        complete: true,
                        usable: true,
                    },
                    &[],
                )
                .unwrap()
        );
        assert!(!store.cancel_reconciliation_read(&key, 7, 2).unwrap());
        assert_eq!(
            evidence(),
            completed,
            "{phase:?}: completion is consumed once"
        );

        claim(7, 3, 200_000);
        store.set_authority_epoch(8).unwrap();
        let obsolete = evidence();
        assert!(
            !store
                .finish_reconciliation_read(
                    &key,
                    (7, 3),
                    ReconciliationReadCompletion {
                        status: Some(401),
                        category: Some("unauthorized"),
                        complete: true,
                        usable: false,
                    },
                    &[],
                )
                .unwrap()
        );
        assert!(
            !in_flight(),
            "{phase:?}: obsolete matching flight is retired, not wedged"
        );
        assert_eq!(
            evidence(),
            obsolete,
            "{phase:?}: old authority supplies no response evidence"
        );
        assert!(
            !store
                .reconciliation_claim_at_stamped(
                    &config,
                    LaneId::Judge,
                    &key,
                    at + 300_000,
                    None,
                    Some((7, 4)),
                )
                .unwrap()
        );
        claim(8, 4, 300_000);
        store.set_authority_epoch(9).unwrap();
        let obsolete = evidence();
        assert!(!store.cancel_reconciliation_read(&key, 8, 4).unwrap());
        assert!(
            !in_flight(),
            "{phase:?}: cancellation also retires obsolete matching flight"
        );
        assert_eq!(evidence(), obsolete);
        claim(9, 5, 400_000);
        let current = evidence();
        assert!(!store.cancel_reconciliation_read(&key, 8, 4).unwrap());
        assert!(
            !store
                .finish_reconciliation_read(
                    &key,
                    (7, 3),
                    ReconciliationReadCompletion {
                        status: Some(401),
                        category: None,
                        complete: true,
                        usable: false,
                    },
                    &[],
                )
                .unwrap()
        );
        assert!(in_flight());
        assert_eq!(
            evidence(),
            current,
            "{phase:?}: retirement cannot clear a newer flight"
        );
        assert!(
            store
                .finish_reconciliation_read(
                    &key,
                    (9, 5),
                    ReconciliationReadCompletion {
                        status: Some(408),
                        category: Some(BOUND_JOB_EXPIRY_CONFLICT),
                        complete: true,
                        usable: false,
                    },
                    &[],
                )
                .unwrap()
        );
        let op = store.operation(1).unwrap().unwrap();
        assert_eq!(
            store.job_expiry_conflict(&op).unwrap(),
            phase == ReadPhase::Job
        );
        let p = store.reconciliation_provenance(1, 1).unwrap().unwrap();
        assert_eq!(p.active_request_sequence, None);
        assert_eq!(p.consecutive_404, 0);
        assert_eq!(p.bound_since, None);
        assert_eq!(
            p.first_observed_at, at,
            "authority changes preserve the actual first observation"
        );
        if phase == ReadPhase::Receipt {
            assert_eq!(
                p.last_status, None,
                "receipt status is not job-404 evidence"
            );
            let inspection = store
                .operation_inspection(&config, &[1], at + 400_000)
                .unwrap();
            assert_eq!(
                inspection[0].reconciliation["binding_age_source"],
                "first_observed_binding"
            );
            assert_eq!(inspection[0].reconciliation["binding_age_seconds"], 400_000);
            assert!(
                store
                    .reconciliation_decay_binding_at(1, at + 400_000)
                    .unwrap()
                    .is_none()
            );
        }
    }
}

fn mine_relevance_fixture() -> (tempfile::TempDir, Config, Store, ReadKey, i64) {
    let (dir, mut config, store) = fixture();
    config.capabilities.mine.mode = Mode::Active;
    config.capabilities.mine.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .mine
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .mine
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    store.db.execute("UPDATE control SET paused=0", []).unwrap();
    store.set_authority_epoch(1).unwrap();
    store.runtime_state(&config, false).unwrap();
    let at = now();
    let key = seed(&store, LaneId::Mine, 1, true);
    store.db.execute("UPDATE operations SET request='{\"solver\":{\"kind\":\"mine\",\"epoch\":9}}' WHERE id=1",[]).unwrap();
    refresh_mine_observation(&store, &config, 10, 1, at);
    (dir, config, store, key, at)
}

#[test]
fn historical_missing_decay_is_revision_aged_dynamic_and_never_a_persisted_floor() {
    let (_dir, config, store, key, at) = mine_relevance_fixture();
    let mut p = store.binding_provenance_at(1, 1, at).unwrap();
    p.bound_since = Some(at - 86_400 + 1);
    p.first_observed_at = at - 86_400 + 1;
    p.consecutive_404 = 2;
    p.observer_authority_epoch = Some(1);
    p.last_status = Some(404);
    p.last_result_at = Some(at - 100);
    store.save_reconciliation_provenance(1, &p).unwrap();
    store
        .db
        .execute(
            "UPDATE read_state SET started_at=?1,finished_at=?1 WHERE operation_id=1",
            [at - 100],
        )
        .unwrap();
    let accounting = accounting::AccountingReadSnapshot::load(&store.db, &config).unwrap();
    let context = store
        .remote_work_context(&config, LaneId::Mine, at, &accounting)
        .unwrap();
    assert_eq!(
        context.nonblocking("unknown", Some(9), "work-1"),
        Some(true)
    );
    assert_eq!(
        store
            .reconciliation_decay_at(&config, 1, &context, at)
            .unwrap(),
        None
    );
    p.bound_since = Some(at - 86_400);
    store.save_reconciliation_provenance(1, &p).unwrap();
    let decay = store
        .reconciliation_decay_at(&config, 1, &context, at)
        .unwrap()
        .unwrap();
    assert_eq!(decay.cadence(), Some(21_600));
    let due = decay.due_at().unwrap();
    assert!((at - 100 + 21_600..=at - 100 + 21_600 + 300).contains(&due));
    assert!(
        store
            .reconciliation_selection(&config, LaneId::Mine, at)
            .unwrap()
            .is_empty()
    );
    assert!(
        !store
            .reconciliation_claim_at_stamped(&config, LaneId::Mine, &key, at, None, Some((1, 2)))
            .unwrap()
    );
    store.db.execute("UPDATE operations SET request='{\"solver\":{\"kind\":\"mine\",\"epoch\":10}}' WHERE id=1",[]).unwrap();
    assert_eq!(
        store
            .reconciliation_decay_at(&config, 1, &context, at)
            .unwrap(),
        None,
        "same epoch is not historical"
    );
    assert!(
        store
            .reconciliation_claim_at_stamped(&config, LaneId::Mine, &key, at, None, Some((1, 2)))
            .unwrap()
    );
    store.cancel_reconciliation_read(&key, 1, 2).unwrap();
    assert_eq!(
        store.read_backoff(&key).unwrap().next_at,
        0,
        "dynamic decay never becomes generic backoff"
    );
    store.db.execute("UPDATE operations SET request='{\"solver\":{\"kind\":\"mine\",\"epoch\":11}}' WHERE id=1",[]).unwrap();
    assert_eq!(
        store
            .reconciliation_decay_at(&config, 1, &context, at)
            .unwrap(),
        None,
        "future work is not historical"
    );
    store
        .db
        .execute("UPDATE operations SET binding_revision=2 WHERE id=1", [])
        .unwrap();
    let new = store.binding_provenance_at(1, 2, at).unwrap();
    assert_eq!(new.bound_since, None);
    assert_eq!(new.first_observed_at, at);
    assert_eq!(new.consecutive_404, 0);
}

#[test]
fn mining_inspection_retains_valid_producer_counts_without_settling_uncertainty() {
    use crate::protocol::{Response, ResponseSource, response_evidence};
    let (_dir, config, store) = fixture();
    for (id, count, source) in [
        (1, 0, ResponseSource::Submit),
        (2, 37, ResponseSource::BoundJob),
        (3, 0, ResponseSource::BoundJob),
        (4, 37, ResponseSource::Submit),
    ] {
        seed(&store, LaneId::Mine, id, false);
        let mut body = json!({"ok":true,"attested":count});
        if source == ResponseSource::BoundJob {
            body["state"] = json!("done");
        }
        let response = Response {
            status: 200,
            body,
            retry_after_seconds: None,
            read_failure: None,
        };
        let evidence =
            serde_json::to_value(response_evidence(LaneId::Mine, source, Some(&response))).unwrap();
        store.record_evidence(id, &evidence).unwrap();
        let row = store
            .operation_inspection(&config, &[id], now())
            .unwrap()
            .remove(0);
        assert_eq!(row.mining["attested"], count);
        assert_eq!(
            store.operation(id).unwrap().unwrap().state,
            "unknown",
            "diagnostic-before-transition crash is still uncertain"
        );
        for (field, value) in [
            ("stage", json!("receipt")),
            ("route", json!("judge")),
            ("status", json!(404)),
            ("reason", json!("queued")),
        ] {
            let mut bad = evidence.clone();
            bad[field] = value;
            store.record_evidence(id, &bad).unwrap();
            assert_eq!(
                store.operation_inspection(&config, &[id], now()).unwrap()[0].mining["status"],
                "not_recorded"
            );
        }
        let mut legacy = evidence;
        legacy.as_object_mut().unwrap().remove("mining");
        store.record_evidence(id, &legacy).unwrap();
        assert_eq!(
            store.operation_inspection(&config, &[id], now()).unwrap()[0].mining["status"],
            "not_recorded"
        );
    }
    let public = serde_json::to_string(
        &store
            .operation_inspection(&config, &[1, 2, 3, 4], now())
            .unwrap(),
    )
    .unwrap();
    assert!(!public.contains("job-"));
    assert!(!public.contains("work-"));
    assert!(!public.contains("earnings"));
}

#[test]
fn rebound_and_restarted_observers_cannot_inherit_missing_continuity() {
    let (_dir, config, store) = fixture();
    let old = seed(&store, LaneId::Judge, 1, false);
    let at = now();
    store.set_authority_epoch(1).unwrap();
    assert!(
        store
            .reconciliation_claim_at_stamped(&config, LaneId::Judge, &old, at, None, Some((1, 1)))
            .unwrap()
    );
    store
        .db
        .execute(
            "UPDATE operations SET binding_revision=2,job_id='replacement-job' WHERE id=1",
            [],
        )
        .unwrap();
    let new = ReadKey::Operation {
        operation_id: 1,
        binding_revision: 2,
        phase: ReadPhase::Job,
    };
    store
        .db
        .execute(
            "DELETE FROM schedule WHERE kind LIKE 'reconciliation:%'",
            [],
        )
        .unwrap();
    assert!(
        store
            .reconciliation_claim_at_stamped(&config, LaneId::Judge, &new, at, None, Some((1, 2)))
            .unwrap()
    );
    assert!(
        !store
            .finish_reconciliation_read(
                &old,
                (1, 1),
                ReconciliationReadCompletion {
                    status: Some(404),
                    category: None,
                    complete: true,
                    usable: false,
                },
                &[],
            )
            .unwrap()
    );
    assert_eq!(
        store
            .reconciliation_provenance(1, 2)
            .unwrap()
            .unwrap()
            .active_request_sequence,
        Some(2)
    );
    store
        .finish_reconciliation_read(
            &new,
            (1, 2),
            ReconciliationReadCompletion {
                status: Some(404),
                category: None,
                complete: true,
                usable: false,
            },
            &[],
        )
        .unwrap();
    let mut p = store.reconciliation_provenance(1, 2).unwrap().unwrap();
    p.bound_since = Some(at - 2 * 86_400);
    p.first_observed_at = at - 2 * 86_400;
    p.consecutive_404 = 2;
    store.save_reconciliation_provenance(1, &p).unwrap();
    store.set_authority_epoch(2).unwrap();
    store
        .db
        .execute(
            "DELETE FROM schedule WHERE kind LIKE 'reconciliation:%'",
            [],
        )
        .unwrap();
    assert!(
        store
            .reconciliation_claim_at_stamped(&config, LaneId::Judge, &new, at, None, Some((2, 3)))
            .unwrap()
    );
    let p = store.reconciliation_provenance(1, 2).unwrap().unwrap();
    assert_eq!(
        p.bound_since,
        Some(at - 2 * 86_400),
        "authority rollover preserves revision age"
    );
    assert_eq!(p.consecutive_404, 0);
    store
        .finish_reconciliation_read(
            &new,
            (2, 3),
            ReconciliationReadCompletion {
                status: Some(404),
                category: None,
                complete: true,
                usable: false,
            },
            &[],
        )
        .unwrap();
    assert_eq!(
        store
            .reconciliation_provenance(1, 2)
            .unwrap()
            .unwrap()
            .consecutive_404,
        1
    );
}

fn aged_missing_provenance(store: &Store, id: i64, at: i64) {
    let mut p = store.binding_provenance_at(id, 1, at).unwrap();
    p.bound_since = Some(at - 86_400);
    p.first_observed_at = at - 86_400;
    p.consecutive_404 = 2;
    p.last_status = Some(404);
    p.last_result_at = Some(at - 100);
    p.observer_authority_epoch = Some(1);
    store.save_reconciliation_provenance(id, &p).unwrap();
    store
        .db
        .execute(
            "UPDATE read_state SET started_at=?2,finished_at=?2 WHERE operation_id=?1",
            params![id, at - 100],
        )
        .unwrap();
}

#[test]
fn decay_pass_is_lazy_and_drops_only_extra_gate_on_current_evidence_change() {
    let (_dir, config, store, key, at) = mine_relevance_fixture();
    aged_missing_provenance(&store, 1, at);
    let mut pass = ReconciliationPass::default();
    assert!(
        store
            .reconciliation_delayed(&config, LaneId::Mine, 1, at, &mut pass)
            .unwrap()
    );
    assert!(
        pass.finite_totals.is_none(),
        "unbounded admission never materializes retained history"
    );
    refresh_mine_observation(&store, &config, 11, 2, at);
    assert!(
        !store
            .reconciliation_delayed(&config, LaneId::Mine, 1, at, &mut pass)
            .unwrap()
    );
    assert!(
        pass.invalidated,
        "source rollover invalidates rather than rescans a captured pass"
    );
    let mut pass = ReconciliationPass::default();
    assert!(
        store
            .reconciliation_delayed(&config, LaneId::Mine, 1, at, &mut pass)
            .unwrap()
    );
    store
        .db
        .execute("UPDATE control SET work_revision=work_revision+1", [])
        .unwrap();
    assert!(
        !store
            .reconciliation_delayed(&config, LaneId::Mine, 1, at, &mut pass)
            .unwrap()
    );
    assert!(pass.invalidated);
    let mut pass = ReconciliationPass::default();
    store
        .db
        .execute(
            "UPDATE read_state SET server_not_before=?1 WHERE operation_id=1",
            [at + 600],
        )
        .unwrap();
    assert!(
        !store
            .reconciliation_claim_with_pass(
                &config,
                LaneId::Mine,
                &key,
                ReconciliationClaim {
                    at,
                    service: None,
                    flight: Some((1, 2)),
                    allow_closed_settlement: false,
                    automatic: true,
                    witnesses: None,
                },
                &mut pass,
                None,
            )
            .unwrap()
    );
    assert_eq!(
        store.read_backoff(&key).unwrap().next_at,
        at + 600,
        "staleness never removes existing floors"
    );
    assert!(
        pass.lanes.iter().all(Option::is_none),
        "source floors are checked before optional relevance"
    );
}

#[test]
fn enabled_unbounded_decay_page_work_does_not_scale_with_historical_backlog() {
    let work = |count: i64| {
        let (_dir, config, store, _key, at) = mine_relevance_fixture();
        aged_missing_provenance(&store, 1, at);
        let tx = store.db.unchecked_transaction().unwrap();
        tx.execute("WITH RECURSIVE ids(n) AS (SELECT 2 UNION ALL SELECT n+1 FROM ids WHERE n<?1)
            INSERT INTO operations(id,kind,work_key,state,request,job_id,generation,revision,created_at,updated_at,binding_revision)
            SELECT n,'mine','old-'||n,'unknown','{\"solver\":{\"kind\":\"mine\",\"epoch\":9}}','job-'||n,0,'test',0,0,1 FROM ids",
            [count]).unwrap();
        tx.execute("INSERT INTO operation_evidence(operation_id,policy) SELECT id,(SELECT policy FROM operation_evidence WHERE operation_id=1) FROM operations WHERE id>1",[]).unwrap();
        tx.execute("INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource,failures,status,started_at,finished_at)
            SELECT 'mine','job',id||':1',id,1,job_id,2,404,?1,?1 FROM operations WHERE id>1",[at-100]).unwrap();
        tx.commit().unwrap();
        let mut pass = ReconciliationPass::default();
        let (rows, steps) = measure_sql_work(&store, || {
            store
                .reconciliation_selection_in(&config, LaneId::Mine, at, &mut pass)
                .unwrap()
        });
        assert!(rows.is_empty());
        assert!(
            pass.lanes.iter().any(Option::is_some),
            "the measured walk actually evaluates enabled decay"
        );
        assert!(pass.finite_totals.is_none());
        steps
    };
    let small = work(256);
    let large = work(8192);
    assert!(
        large <= small * 2 + 1000,
        "enabled decay grew with history: {small} -> {large}"
    );
}

#[test]
fn legacy_binding_age_is_a_lower_bound_and_seven_day_cadence_is_exact() {
    let (_dir, config, store, _key, at) = mine_relevance_fixture();
    aged_missing_provenance(&store, 1, at);
    let mut p = store.reconciliation_provenance(1, 1).unwrap().unwrap();
    p.bound_since = None;
    p.first_observed_at = at - 86_400 + 1;
    store.save_reconciliation_provenance(1, &p).unwrap();
    let accounting = accounting::AccountingReadSnapshot::load(&store.db, &config).unwrap();
    let context = store
        .remote_work_context(&config, LaneId::Mine, at, &accounting)
        .unwrap();
    assert!(
        store
            .reconciliation_decay_at(&config, 1, &context, at)
            .unwrap()
            .is_none()
    );
    p.first_observed_at = at - 86_400;
    store.save_reconciliation_provenance(1, &p).unwrap();
    assert_eq!(
        store
            .reconciliation_decay_at(&config, 1, &context, at)
            .unwrap()
            .unwrap()
            .cadence(),
        Some(21_600)
    );
    p.first_observed_at = at - 7 * 86_400;
    store.save_reconciliation_provenance(1, &p).unwrap();
    assert_eq!(
        store
            .reconciliation_decay_at(&config, 1, &context, at)
            .unwrap()
            .unwrap()
            .cadence(),
        Some(86_400)
    );
    let row = store
        .operation_inspection(&config, &[1], at)
        .unwrap()
        .remove(0);
    assert_eq!(
        row.reconciliation["binding_age_source"],
        "first_observed_binding"
    );
    assert_eq!(row.reconciliation["binding_age_seconds"], 7 * 86_400);
}

#[test]
fn decayed_history_walk_keeps_fresh_arrivals_and_eventually_services_older_due_job() {
    let (_dir, mut config, store, _key, at) = mine_relevance_fixture();
    config
        .capabilities
        .mine
        .schedule
        .observation_max_age_seconds = 86_400;
    store.runtime_state(&config, false).unwrap();
    refresh_mine_observation(&store, &config, 10, 2, at);
    for id in 2..=130 {
        seed(&store, LaneId::Mine, id, true);
        store.db.execute("UPDATE operations SET request='{\"solver\":{\"kind\":\"mine\",\"epoch\":9}}' WHERE id=?1",[id]).unwrap();
        aged_missing_provenance(&store, id, at);
    }
    let mut served_old = false;
    for round in 0..5 {
        let fresh = 200 + round;
        seed(&store, LaneId::Mine, fresh, false);
        let mut pass = ReconciliationPass::default();
        let selected = store
            .reconciliation_selection_in(&config, LaneId::Mine, at, &mut pass)
            .unwrap();
        assert!(selected.len() <= 2);
        assert!(
            selected
                .iter()
                .any(|(id, service)| *id == fresh && *service == ReconciliationService::Recent)
        );
        if selected
            .iter()
            .any(|(id, service)| *id == 1 && *service == ReconciliationService::Missing)
        {
            served_old = true;
            break;
        }
    }
    assert!(
        served_old,
        "bounded ineligible pages advance despite continuously arriving fresh jobs"
    );
}

#[test]
fn judge_history_requires_complete_positive_inventory_absence() {
    let (_dir, mut config, store) = fixture();
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.judge.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .judge
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    store.set_authority_epoch(1).unwrap();
    store.runtime_state(&config, false).unwrap();
    let at = now();
    let stamp = AdmissionStampSnapshot {
        account_generation: store.control().unwrap().generation,
        lane_control_revision: 0,
        authority_epoch: 1,
        lane_config_revision: config.lane_revision(LaneId::Judge).unwrap(),
    };
    let assessment = json!({"source":"validated_assignment_inventory","observed_at":at,"valid_until":at+120,"completeness":"complete",
        "negative_proof":"single_page_request_start",
        "observed_opportunities":0,"eligible_candidates":0,"exclusions":{},"locally_judgeable":false,
        "excluded_work":[],"excluded_work_truncated":false});
    let set = |assessment: Value| {
        store
            .db
            .execute(
                "UPDATE runtime_state SET lane_participation=?1",
                [json!({"judge":{"stamp":stamp,"assessment":assessment}}).to_string()],
            )
            .unwrap();
    };
    set(assessment.clone());
    let current = || {
        store
            .remote_observation_context(&config, LaneId::Judge, at, true)
            .unwrap()
    };
    assert!(current().historical(None, "known-private-key", at - 1));
    assert!(
        !current().historical(None, "known-private-key", at),
        "same-second operation updated_at must not be proven absent by observed_at == updated_at"
    );
    let mut missing_source = assessment.clone();
    missing_source.as_object_mut().unwrap().remove("source");
    set(missing_source);
    assert!(
        !current().historical(None, "known-private-key", at - 1),
        "assessment lacking source must fail unified judging_assignment_proven_absent proof"
    );
    let mut partial = assessment.clone();
    partial["excluded_work_truncated"] = json!(true);
    set(partial);
    assert!(!current().historical(None, "known-private-key", at - 1));
    let mut present = assessment.clone();
    present["observed_opportunities"] = json!(1);
    present["exclusions"] = json!({"already_attempted":1});
    present["excluded_work"] =
        json!([{"work_key":"known-private-key","reason":"already_attempted"}]);
    set(present);
    assert!(!current().historical(None, "known-private-key", at - 1));
    let mut stale = assessment;
    stale["valid_until"] = json!(at);
    set(stale);
    assert!(!current().historical(None, "known-private-key", at - 1));
}

#[test]
fn finite_capacity_is_canonical_and_changed_policy_does_not_reuse_pass_totals() {
    let (_dir, mut config, store, _key, at) = mine_relevance_fixture();
    aged_missing_provenance(&store, 1, at);
    config
        .capabilities
        .mine
        .participation
        .max_unresolved_operations = CountLimit::Bounded(1);
    store.runtime_state(&config, false).unwrap();
    refresh_mine_observation(&store, &config, 10, 2, at);
    let mut pass = ReconciliationPass::default();
    assert!(
        !store
            .reconciliation_delayed(&config, LaneId::Mine, 1, at, &mut pass)
            .unwrap(),
        "a capacity-blocked lane receives no additional decay"
    );
    assert!(pass.finite_totals.is_some());
    config
        .capabilities
        .mine
        .participation
        .max_unresolved_operations = CountLimit::Bounded(2);
    store.runtime_state(&config, false).unwrap();
    refresh_mine_observation(&store, &config, 10, 3, at);
    assert!(
        !store
            .reconciliation_delayed(&config, LaneId::Mine, 1, at, &mut pass)
            .unwrap()
    );
    assert!(
        pass.invalidated,
        "changed captured policy cannot borrow stale totals"
    );
    let mut fresh = ReconciliationPass::default();
    assert!(
        store
            .reconciliation_delayed(&config, LaneId::Mine, 1, at, &mut fresh)
            .unwrap()
    );
}

fn refresh_mine_observation(store: &Store, config: &Config, epoch: u64, sequence: u64, at: i64) {
    let admission = AdmissionStampSnapshot {
        account_generation: store.control().unwrap().generation,
        lane_control_revision: store
            .db
            .query_row(
                "SELECT control_revision FROM lane_control WHERE lane='mine'",
                [],
                |r| r.get(0),
            )
            .unwrap(),
        authority_epoch: 1,
        lane_config_revision: config.lane_revision(LaneId::Mine).unwrap(),
    };
    assert!(
        store
            .observe_lane(
                LaneId::Mine,
                LaneObservationStamp {
                    authority_epoch: 1,
                    generation: store.control().unwrap().generation,
                    request_sequence: sequence,
                    started_at: at,
                    completed_at: at,
                },
                LaneObservation {
                    epoch,
                    answered: false,
                    fingerprint: "test",
                    challenge: &json!({})
                },
                &admission
            )
            .unwrap()
    );
}

#[test]
fn legacy_challenge_provenance_absence_keeps_ordinary_reconciliation() {
    let (_dir, config, store, _key, at) = mine_relevance_fixture();
    aged_missing_provenance(&store, 1, at);
    store.db.execute("UPDATE runtime_state SET lane_participation=json_remove(lane_participation,'$.challenge_provenance')",[]).unwrap();
    let accounting = accounting::AccountingReadSnapshot::load(&store.db, &config).unwrap();
    let context = store
        .remote_work_context(&config, LaneId::Mine, at, &accounting)
        .unwrap();
    assert_eq!(
        context.nonblocking("unknown", Some(9), "work-1"),
        Some(true),
        "new optional decay provenance is not an ordinary participation requirement"
    );
    assert!(
        store
            .reconciliation_decay_at(&config, 1, &context, at)
            .unwrap()
            .is_none()
    );
    let mut pass = ReconciliationPass::default();
    let selected = store
        .reconciliation_selection_in(&config, LaneId::Mine, at, &mut pass)
        .unwrap();
    assert!(selected.iter().any(|(id, _)| *id == 1));
    assert!(pass.lanes.iter().all(Option::is_none));
    assert_eq!(store.operation(1).unwrap().unwrap().state, "unknown");
}

fn remote_context_constructions() -> usize {
    crate::store::projection::REMOTE_CONTEXT_CONSTRUCTIONS.with(std::cell::Cell::get)
}

#[test]
fn decay_context_constructs_once_across_pages_and_claims_without_renewing_expiry() {
    let (_dir, config, store, key, at) = mine_relevance_fixture();
    aged_missing_provenance(&store, 1, at);
    store
        .db
        .execute(
            "DELETE FROM schedule WHERE kind LIKE 'reconciliation:%'",
            [],
        )
        .unwrap();
    let (one_sel, stmts_one) = crate::os::sqlite::count_statements(&store.db, || {
        store
            .reconciliation_selection_in(
                &config,
                LaneId::Mine,
                at,
                &mut ReconciliationPass::default(),
            )
            .unwrap()
    });
    assert!(one_sel.is_empty());
    for id in 2..=50 {
        seed(&store, LaneId::Mine, id, true);
        store.db.execute(
            "UPDATE operations SET request='{\"solver\":{\"kind\":\"mine\",\"epoch\":9}}' WHERE id=?1",
            [id],
        ).unwrap();
        aged_missing_provenance(&store, id, at);
    }
    store
        .db
        .execute(
            "DELETE FROM schedule WHERE kind LIKE 'reconciliation:%'",
            [],
        )
        .unwrap();
    let (many_sel, stmts_many) = crate::os::sqlite::count_statements(&store.db, || {
        store
            .reconciliation_selection_in(
                &config,
                LaneId::Mine,
                at,
                &mut ReconciliationPass::default(),
            )
            .unwrap()
    });
    assert!(many_sel.is_empty());
    assert_eq!(
        stmts_many, stmts_one,
        "delayed candidates on the same selection page must not perform per-row DB checks"
    );
    for id in 51..=130 {
        seed(&store, LaneId::Mine, id, true);
        store.db.execute(
            "UPDATE operations SET request='{\"solver\":{\"kind\":\"mine\",\"epoch\":9}}' WHERE id=?1",
            [id],
        ).unwrap();
        aged_missing_provenance(&store, id, at);
    }
    store
        .db
        .execute(
            "DELETE FROM schedule WHERE kind LIKE 'reconciliation:%'",
            [],
        )
        .unwrap();
    let baseline = remote_context_constructions();
    let mut pass = ReconciliationPass::default();
    for _ in 0..3 {
        assert!(
            store
                .reconciliation_selection_in(&config, LaneId::Mine, at, &mut pass)
                .unwrap()
                .is_empty()
        );
        assert!(
            !pass.invalidated,
            "our cursor writes must not invalidate source reuse"
        );
        assert_eq!(remote_context_constructions() - baseline, 1);
    }
    assert!(
        !store
            .reconciliation_claim_with_pass(
                &config,
                LaneId::Mine,
                &key,
                ReconciliationClaim {
                    at,
                    service: None,
                    flight: Some((1, 2)),
                    allow_closed_settlement: false,
                    automatic: true,
                    witnesses: None,
                },
                &mut pass,
                None,
            )
            .unwrap()
    );
    assert_eq!(
        remote_context_constructions() - baseline,
        1,
        "claim uses the captured context"
    );
    let expiry = at + config.schedule(LaneId::Mine).observation_max_age_seconds as i64;
    assert!(
        !store
            .reconciliation_claim_with_pass(
                &config,
                LaneId::Mine,
                &key,
                ReconciliationClaim {
                    at: expiry,
                    service: None,
                    flight: Some((1, 3)),
                    allow_closed_settlement: false,
                    automatic: true,
                    witnesses: None,
                },
                &mut pass,
                None,
            )
            .unwrap(),
        "monotone historical epoch preserves 404 decay across observation expiry"
    );
    assert!(!pass.invalidated);
    assert_eq!(
        remote_context_constructions() - baseline,
        1,
        "cached stamped context is reused without reconstruction"
    );
    assert!(pass.finite_totals.is_none());
}

#[test]
fn decay_pass_rejects_same_stamp_assessment_replacement_without_reconstruction() {
    let (_dir, mut config, store) = fixture();
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.judge.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .judge
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .judge
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    store.db.execute("UPDATE control SET paused=0", []).unwrap();
    store.set_authority_epoch(1).unwrap();
    store.runtime_state(&config, false).unwrap();
    let at = now();
    seed(&store, LaneId::Judge, 1, true);
    aged_missing_provenance(&store, 1, at);
    let stamp = AdmissionStampSnapshot {
        account_generation: store.control().unwrap().generation,
        lane_control_revision: 0,
        authority_epoch: 1,
        lane_config_revision: config.lane_revision(LaneId::Judge).unwrap(),
    };
    let mut assessment = json!({
        "source":"validated_assignment_inventory",
        "observed_at":at,"valid_until":at+120,"completeness":"complete",
        "negative_proof":"single_page_request_start",
        "observed_opportunities":1,"eligible_candidates":0,
        "exclusions":{"already_attempted":1},"locally_judgeable":false,
        "excluded_work":[{"work_key":"other-work","reason":"already_attempted"}],
        "excluded_work_truncated":false
    });
    store
        .record_lane_participation(LaneId::Judge, &stamp, &assessment)
        .unwrap();
    let baseline = remote_context_constructions();
    let source = store.reconciliation_source_stamp(LaneId::Judge).unwrap();
    let mut pass = ReconciliationPass::default();
    assert!(
        store
            .reconciliation_delayed(&config, LaneId::Judge, 1, at, &mut pass)
            .unwrap()
    );
    assessment["excluded_work"][0]["work_key"] = json!("work-1");
    store
        .record_lane_participation(LaneId::Judge, &stamp, &assessment)
        .unwrap();
    assert_eq!(
        store.reconciliation_source_stamp(LaneId::Judge).unwrap(),
        source,
        "same-second replacement deliberately retains every narrow source stamp"
    );
    assert!(
        !store
            .reconciliation_delayed(&config, LaneId::Judge, 1, at, &mut pass)
            .unwrap()
    );
    assert!(pass.invalidated);
    assert_eq!(
        remote_context_constructions() - baseline,
        1,
        "native SQLite change evidence invalidates instead of comparing full witnesses"
    );
}

#[test]
fn decay_pass_external_commit_is_not_blessed_by_cursor_writes() {
    let (_dir, config, store, _key, at) = mine_relevance_fixture();
    aged_missing_provenance(&store, 1, at);
    let mut pass = ReconciliationPass::default();
    assert!(
        store
            .reconciliation_selection_in(&config, LaneId::Mine, at, &mut pass)
            .unwrap()
            .is_empty()
    );
    let captured = pass.database_stamp.unwrap();
    let external = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    external.execute(
        "UPDATE lane_observations SET challenge=json_set(challenge,'$.same_stamp_change',1) WHERE lane='mine'",
        [],
    ).unwrap();
    assert_eq!(
        store.db.total_changes(),
        captured.0,
        "external commit is invisible to local total_changes"
    );
    let baseline = remote_context_constructions();
    let selected = store
        .reconciliation_selection_in(&config, LaneId::Mine, at, &mut pass)
        .unwrap();
    assert!(pass.invalidated);
    assert!(
        selected.iter().any(|(id, _)| *id == 1),
        "ordinary reconciliation remains eligible"
    );
    assert_eq!(
        pass.database_stamp.unwrap().1,
        captured.1,
        "cursor writes never renew data_version"
    );
    assert_eq!(remote_context_constructions(), baseline);
}

#[test]
fn transient_errors_preserve_consecutive_404_and_14d_rung_requires_recent_origin_2xx() {
    let (_dir, _config, store, key, at) = mine_relevance_fixture();
    let since = at - 15 * 86_400;
    store.set_authority_epoch(1).unwrap();
    // Seed 2 consecutive 404s bound 15 days ago.
    let prov = ReconciliationProvenance {
        binding_revision: 1,
        bound_since: Some(since),
        first_observed_at: since,
        consecutive_404: 2,
        last_result_at: Some(at - 60),
        last_status: Some(404),
        observer_authority_epoch: Some(1),
        active_request_sequence: Some(10),
    };
    store.save_reconciliation_provenance(1, &prov).unwrap();
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO read_state(owner,purpose,resource,operation_id,binding_revision,retired,failures,in_flight,started_at,finished_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('mine','job','1:1',1,1,0,2,1,?1,?1,404,0,0,0)",
            [at - 60],
        )
        .unwrap();

    assert!(
        store
            .finish_reconciliation_read(
                &key,
                (1, 10),
                ReconciliationReadCompletion {
                    status: Some(502),
                    category: Some("server_error"),
                    complete: true,
                    usable: false,
                },
                &[],
            )
            .unwrap()
    );
    let check_at = now().max(at);
    let after_502 = store.reconciliation_provenance(1, 1).unwrap().unwrap();
    assert_eq!(after_502.consecutive_404, 2);
    assert_eq!(after_502.last_status, Some(502));
    assert_eq!(
        store
            .reconciliation_decay_binding_at(1, check_at)
            .unwrap()
            .expect("decay floor must survive transient 502")
            .cadence(),
        Some(86_400)
    );

    // A transient timeout (status=None) must also preserve consecutive_404 = 2 and the decay floor.
    let mut p_to = after_502;
    p_to.active_request_sequence = Some(105);
    store.save_reconciliation_provenance(1, &p_to).unwrap();
    store
        .db
        .execute(
            "UPDATE read_state SET in_flight=1, started_at=?1 WHERE operation_id=1 AND purpose='job'",
            [at - 30],
        )
        .unwrap();
    assert!(
        store
            .finish_reconciliation_read(
                &key,
                (1, 105),
                ReconciliationReadCompletion {
                    status: None,
                    category: Some("timeout"),
                    complete: false,
                    usable: false,
                },
                &[],
            )
            .unwrap()
    );
    let check_at = now().max(check_at);
    let after_timeout = store.reconciliation_provenance(1, 1).unwrap().unwrap();
    assert_eq!(after_timeout.consecutive_404, 2);
    assert_eq!(after_timeout.last_status, None);
    assert_eq!(
        store
            .reconciliation_decay_binding_at(1, check_at)
            .unwrap()
            .expect("decay floor must survive transient timeout")
            .cadence(),
        Some(86_400)
    );

    // A subsequent 404 keeps consecutive_404 = 2 and restores HTTP 404 status.
    let mut p2 = after_timeout;
    p2.active_request_sequence = Some(11);
    store.save_reconciliation_provenance(1, &p2).unwrap();
    store
        .db
        .execute(
            "UPDATE read_state SET in_flight=1, started_at=?1 WHERE operation_id=1 AND purpose='job'",
            [at - 10],
        )
        .unwrap();
    assert!(
        store
            .finish_reconciliation_read(
                &key,
                (1, 11),
                ReconciliationReadCompletion {
                    status: Some(404),
                    category: Some("not_found"),
                    complete: true,
                    usable: false,
                },
                &[],
            )
            .unwrap()
    );
    let after_404 = store.reconciliation_provenance(1, 1).unwrap().unwrap();
    assert_eq!(after_404.consecutive_404, 2);
    assert_eq!(after_404.last_status, Some(404));

    // Without a recent same-origin 2xx read, >= 14d falls back to 24h (86_400s).
    store
        .db
        .execute(
            "DELETE FROM read_state WHERE (owner='account' AND purpose='identity') OR purpose='discovery'",
            [],
        )
        .unwrap();
    let check_at = now().max(at);
    let decay_no_2xx = store
        .reconciliation_decay_binding_at(1, check_at)
        .unwrap()
        .expect("decay binding expected");
    assert_eq!(decay_no_2xx.cadence(), Some(86_400));
    assert!(!decay_no_2xx.is_retired());

    // With a recent same-origin strict-2xx (`last_http_success_at` within 24h, even if a later
    // read got 503), >= 14d retires background polling to 0 polls.
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO read_state(owner,purpose,resource,retired,failures,in_flight,started_at,finished_at,last_http_success_at,last_success_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('account','identity','account:identity',0,1,0,?1,?1,?2,?2,503,0,0,0)",
            params![check_at - 10, check_at - 30],
        )
        .unwrap();
    let decay_with_2xx = store
        .reconciliation_decay_binding_at(1, check_at)
        .unwrap()
        .expect("14d+ retirement expected");
    assert!(decay_with_2xx.is_retired());
    assert_eq!(decay_with_2xx.due_at(), None);

    // An authoritative non-404 2xx response resets consecutive_404 to 0.
    let mut p3 = store.reconciliation_provenance(1, 1).unwrap().unwrap();
    p3.active_request_sequence = Some(12);
    store.save_reconciliation_provenance(1, &p3).unwrap();
    store
        .db
        .execute(
            "UPDATE read_state SET in_flight=1 WHERE operation_id=1 AND purpose='job'",
            [],
        )
        .unwrap();
    assert!(
        store
            .finish_reconciliation_read(
                &key,
                (1, 12),
                ReconciliationReadCompletion {
                    status: Some(200),
                    category: None,
                    complete: true,
                    usable: true,
                },
                &[],
            )
            .unwrap()
    );
    assert_eq!(
        store
            .reconciliation_provenance(1, 1)
            .unwrap()
            .unwrap()
            .consecutive_404,
        0
    );
}

#[test]
fn monotone_historical_404_stays_decayed_across_stale_discovery_and_matches_inspection() {
    let (_dir, config, store, key, at) = mine_relevance_fixture();
    aged_missing_provenance(&store, 1, at);
    // Simulate transient MinePOA discovery outage (observation expired by 300s) plus
    // a transient timeout (`status=None`) on the dead job read itself.
    let stale_at = at + config.schedule(LaneId::Mine).observation_max_age_seconds as i64 + 300;
    let mut p = store.reconciliation_provenance(1, 1).unwrap().unwrap();
    p.last_status = None;
    p.last_result_at = Some(stale_at - 10);
    store.save_reconciliation_provenance(1, &p).unwrap();
    store
        .db
        .execute(
            "UPDATE read_state SET status=NULL, failure_category='timeout', started_at=?1, finished_at=?1, local_next_at=?2
             WHERE operation_id=1 AND purpose='job' AND retired=0",
            params![stale_at - 10, stale_at + 900],
        )
        .unwrap();

    // Scheduler (`reconciliation_delayed`) and inspection (`bound_next_observation`) must agree.
    let mut pass = ReconciliationPass::default();
    assert!(
        store
            .reconciliation_delayed(&config, LaneId::Mine, 1, stale_at, &mut pass)
            .unwrap(),
        "monotone historical 404 job must stay decayed during stale discovery + transient timeout"
    );
    assert!(
        !store
            .reconciliation_claim_with_pass(
                &config,
                LaneId::Mine,
                &key,
                ReconciliationClaim {
                    at: stale_at,
                    service: None,
                    flight: Some((1, 9)),
                    allow_closed_settlement: false,
                    automatic: true,
                    witnesses: None,
                },
                &mut pass,
                None,
            )
            .unwrap()
    );
    let accounting = accounting::AccountingReadSnapshot::load(&store.db, &config).unwrap();
    let context = store
        .remote_work_context(&config, LaneId::Mine, stale_at, &accounting)
        .unwrap();
    let decay = store
        .reconciliation_decay_at(&config, 1, &context, stale_at)
        .unwrap();
    assert!(
        decay.is_some(),
        "inspection must report the same decay floor"
    );
    let obs = store
        .bound_next_observation(&config, 1, &context, stale_at)
        .unwrap();
    assert_eq!(obs["floor_kind"], "historical_missing_binding");
    assert_eq!(obs["historical_cadence_qualified"], true);
    assert_eq!(obs["consecutive_404"], 2);
    assert!(obs["http_status"].is_null());
}

#[test]
fn judge_decay_uses_monotone_two_epoch_lag_but_expires_valid_until_when_epoch_absent_or_recent() {
    let (_dir, mut config, store) = fixture();
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.judge.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .judge
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .judge
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    store.db.execute("UPDATE control SET paused=0", []).unwrap();
    store.set_authority_epoch(1).unwrap();
    store.runtime_state(&config, false).unwrap();
    let at = now();
    // Stamped current-authority observation at epoch 20 on answer lane.
    let generation = store.control().unwrap().generation;
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
             VALUES ('answer',1,?1,1,?2,?2,20,?2,0,'fp','{}')",
            params![generation, at],
        )
        .unwrap();

    // Op 1: Judge job from epoch 18 (>=2 epochs behind 20).
    seed(&store, LaneId::Judge, 1, true);
    store
        .db
        .execute(
            "UPDATE operations SET request='{\"solver\":{\"kind\":\"judge\",\"epoch\":18}}' WHERE id=1",
            [],
        )
        .unwrap();
    aged_missing_provenance(&store, 1, at);

    // Op 2: Judge job from epoch 19 (only 1 epoch behind 20 -> still needs fresh assessment).
    seed(&store, LaneId::Judge, 2, true);
    store
        .db
        .execute(
            "UPDATE operations SET request='{\"solver\":{\"kind\":\"judge\",\"epoch\":19}}' WHERE id=2",
            [],
        )
        .unwrap();
    aged_missing_provenance(&store, 2, at);

    // Op 3: Judge job with no epoch (needs fresh assessment).
    seed(&store, LaneId::Judge, 3, true);
    aged_missing_provenance(&store, 3, at);

    let stamp = AdmissionStampSnapshot {
        account_generation: generation,
        lane_control_revision: 0,
        authority_epoch: 1,
        lane_config_revision: config.lane_revision(LaneId::Judge).unwrap(),
    };
    let present_assessment = json!({
        "source":"validated_assignment_inventory",
        "observed_at":at,"valid_until":at+120,"completeness":"complete",
        "negative_proof":"single_page_request_start",
        "observed_opportunities":1,"eligible_candidates":0,
        "exclusions":{"already_attempted":1},"locally_judgeable":false,
        "excluded_work":[{"work_key":"work-1","reason":"already_attempted"}],
        "excluded_work_truncated":false
    });
    store
        .record_lane_participation(LaneId::Judge, &stamp, &present_assessment)
        .unwrap();
    let mut active_pass = ReconciliationPass::default();
    assert!(
        !store
            .reconciliation_delayed(&config, LaneId::Judge, 1, at, &mut active_pass)
            .unwrap(),
        "monotone two-epoch lag must not override affirmative current Judge inventory relevance"
    );
    let accounting_present = accounting::AccountingReadSnapshot::load(&store.db, &config).unwrap();
    let context_present = store
        .remote_work_context(&config, LaneId::Judge, at, &accounting_present)
        .unwrap();
    assert!(
        store
            .reconciliation_decay_at(&config, 1, &context_present, at)
            .unwrap()
            .is_none(),
        "affirmative current Judge inventory must keep decay ordinary"
    );
    let obs_present = store
        .bound_next_observation(&config, 1, &context_present, at)
        .unwrap();
    assert_eq!(obs_present["scope"], "current");
    assert_eq!(obs_present["historical_cadence_qualified"], false);

    let assessment = json!({
        "source":"validated_assignment_inventory",
        "observed_at":at,"valid_until":at+120,"completeness":"complete",
        "negative_proof":"single_page_request_start",
        "observed_opportunities":0,"eligible_candidates":0,
        "exclusions":{},"locally_judgeable":false,
        "excluded_work":[],"excluded_work_truncated":false
    });
    store
        .record_lane_participation(LaneId::Judge, &stamp, &assessment)
        .unwrap();

    // Past valid_until: checking a non-monotone recent Judge op (epoch 19, E-1) or
    // epochless op FIRST must NOT invalidate the pass for older monotone ops (epoch 18, E-2).
    let expired = at + 200;
    let mut pass = ReconciliationPass::default();
    assert!(
        !store
            .reconciliation_delayed(&config, LaneId::Judge, 2, expired, &mut pass)
            .unwrap(),
        "judge op only 1 epoch behind must still require fresh assessment"
    );
    assert!(
        !pass.invalidated,
        "non-monotone row missing fresh assessment must not invalidate pass for older rows"
    );
    assert!(
        store
            .reconciliation_delayed(&config, LaneId::Judge, 1, expired, &mut pass)
            .unwrap(),
        "judge op >=2 epochs behind stamped observed epoch must stay decayed in the same pass"
    );
    assert!(
        !store
            .reconciliation_delayed(&config, LaneId::Judge, 3, expired, &mut pass)
            .unwrap(),
        "judge op lacking epoch must expire at valid_until"
    );
    assert!(
        store
            .reconciliation_delayed(&config, LaneId::Judge, 1, expired, &mut pass)
            .unwrap(),
        "epoch-18 judge op must remain decayed even after epochless op in the same pass"
    );
}

#[test]
fn exhaustive_next_consecutive_404_transition_proof() {
    let priors = [0i64, 1, 2];
    let statuses = [
        None,
        Some(200u16),
        Some(202),
        Some(400),
        Some(404),
        Some(408),
        Some(429),
        Some(500),
        Some(502),
        Some(503),
    ];
    let categories = [
        None,
        Some("not_found"),
        Some("timeout"),
        Some("unavailable"),
        Some("bound_job_expiry_conflict"),
    ];
    let mut checked = 0usize;
    for prior in priors {
        for complete in [false, true] {
            for cancel in [false, true] {
                for status in statuses {
                    for category in categories {
                        let next = next_consecutive_404(prior, complete, cancel, status, category)
                            .unwrap();
                        checked += 1;
                        assert!(next <= 2);
                        let qualified_404 = complete
                            && !cancel
                            && status == Some(404)
                            && matches!(category, None | Some("not_found"));
                        let preserves_transient = prior == 2
                            && (cancel || status.is_none() || status.is_some_and(|c| c >= 500));
                        if i64::from(next) > prior {
                            assert!(qualified_404);
                        }
                        if prior < 2 && !qualified_404 {
                            assert_eq!(next, 0);
                        }
                        if !cancel && matches!(status, Some(200 | 202 | 400 | 408 | 429)) {
                            assert_eq!(next, 0);
                        }
                        if !cancel && !complete && status == Some(404) {
                            assert_eq!(next, 0);
                        }
                        if !qualified_404 && preserves_transient {
                            assert_eq!(next, 2);
                        }
                    }
                }
            }
        }
    }
    assert_eq!(checked, 600);
    for invalid in [-1i64, 3, 255] {
        assert!(next_consecutive_404(invalid, true, false, Some(404), Some("not_found")).is_err());
    }
    let (_dir, _config, store, _key, at) = mine_relevance_fixture();
    for bad in [-1i64, 3] {
        store
            .db
            .execute(
                "INSERT OR REPLACE INTO operation_evidence(operation_id,policy) VALUES (1, json_object('reconciliation', json_object('binding_revision',1,'bound_since',?1,'first_observed_at',?1,'consecutive_404',?2,'last_result_at',?1,'last_status',404)))",
                params![at - 10, bad],
            )
            .unwrap();
        assert!(store.reconciliation_provenance(1, 1).is_err());
    }
}

#[test]
fn real_sqlite_multi_step_404_outage_rebind_and_restart_trace_preserves_no_replay() {
    let (_dir, config, store, key, at) = mine_relevance_fixture();
    // Helper to stamp an active job read and complete it.
    let run_job_read = |store: &Store,
                        seq: u64,
                        status: Option<u16>,
                        cat: Option<&str>,
                        complete: bool| {
        let mut p = store.binding_provenance_at(1, 1, at).unwrap();
        p.bound_since = Some(at - 2 * 86_400);
        p.first_observed_at = at - 2 * 86_400;
        p.observer_authority_epoch = Some(1);
        p.active_request_sequence = Some(seq);
        store.save_reconciliation_provenance(1, &p).unwrap();
        store
            .db
            .execute(
                "INSERT OR REPLACE INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource,retired,failures,in_flight,started_at,finished_at,status,failure_category,local_next_at,server_not_before,retained_conservative_floor)
                 VALUES ('mine','job','1:1',1,1,'job-1',0,2,1,?1,?1,?2,?3,0,0,0)",
                params![at - 10, status.map(i64::from), cat],
            )
            .unwrap();
        let usable = complete && status.is_some_and(|code| (200..300).contains(&code));
        assert!(
            store
                .finish_reconciliation_read(
                    &key,
                    (1, seq),
                    ReconciliationReadCompletion {
                        status,
                        category: cat,
                        complete,
                        usable,
                    },
                    &[],
                )
                .unwrap()
        );
    };

    // Step 1: 404 -> timeout -> 404 MUST NOT reach qualification (streak resets on pre-qual timeout).
    run_job_read(&store, 10, Some(404), Some("not_found"), true);
    assert_eq!(
        store
            .reconciliation_provenance(1, 1)
            .unwrap()
            .unwrap()
            .consecutive_404,
        1
    );
    run_job_read(&store, 11, None, Some("timeout"), false);
    assert_eq!(
        store
            .reconciliation_provenance(1, 1)
            .unwrap()
            .unwrap()
            .consecutive_404,
        0
    );
    run_job_read(&store, 12, Some(404), Some("not_found"), true);
    assert_eq!(
        store
            .reconciliation_provenance(1, 1)
            .unwrap()
            .unwrap()
            .consecutive_404,
        1
    );
    assert!(
        store
            .reconciliation_decay_binding_at(1, at)
            .unwrap()
            .is_none()
    );

    // Step 2: Second consecutive 404 reaches qualification (2), then timeout preserves 2.
    run_job_read(&store, 13, Some(404), Some("not_found"), true);
    assert_eq!(
        store
            .reconciliation_provenance(1, 1)
            .unwrap()
            .unwrap()
            .consecutive_404,
        2
    );
    run_job_read(&store, 14, None, Some("timeout"), false);
    assert_eq!(
        store
            .reconciliation_provenance(1, 1)
            .unwrap()
            .unwrap()
            .consecutive_404,
        2
    );
    // Update read_state status to NULL to mirror live timeout completion and check stale discovery.
    store
        .db
        .execute(
            "UPDATE read_state SET status=NULL, in_flight=0 WHERE operation_id=1 AND purpose='job'",
            [],
        )
        .unwrap();
    let stale_at = at + config.schedule(LaneId::Mine).observation_max_age_seconds as i64 + 600;
    let mut pass = ReconciliationPass::default();
    assert!(
        store
            .reconciliation_delayed(&config, LaneId::Mine, 1, stale_at, &mut pass)
            .unwrap(),
        "qualified 404 after timeout must stay decayed across stale discovery"
    );
    // Invariant: unknown op state is NEVER silently cleared or replayed.
    assert_eq!(store.operation(1).unwrap().unwrap().state, "unknown");

    // Step 3: HTTP 408 and 429 and usable 202 each reset streak to 0.
    for (seq, code) in [(15u64, 408u16), (16, 429), (17, 202)] {
        run_job_read(&store, seq * 10, Some(404), Some("not_found"), true);
        run_job_read(&store, seq * 10 + 1, Some(404), Some("not_found"), true);
        assert_eq!(
            store
                .reconciliation_provenance(1, 1)
                .unwrap()
                .unwrap()
                .consecutive_404,
            2
        );
        run_job_read(&store, seq * 10 + 2, Some(code), None, true);
        assert_eq!(
            store
                .reconciliation_provenance(1, 1)
                .unwrap()
                .unwrap()
                .consecutive_404,
            0,
            "HTTP {code} must reset consecutive_404"
        );
    }

    // Step 4: Re-qualify, then stale authority completion is fenced without corrupting state.
    run_job_read(&store, 200, Some(404), Some("not_found"), true);
    run_job_read(&store, 201, Some(404), Some("not_found"), true);
    store.set_authority_epoch(2).unwrap();
    // Reopen Store to simulate clean process restart: op remains unknown, zero replay.
    let reopened = Store::open(&config).unwrap();
    assert_eq!(reopened.operation(1).unwrap().unwrap().state, "unknown");
    // Rebind (`binding_revision` 1 -> 2) begins fresh provenance with consecutive_404 == 0.
    reopened
        .db
        .execute("UPDATE operations SET binding_revision=2 WHERE id=1", [])
        .unwrap();
    assert_eq!(
        reopened
            .binding_provenance_at(1, 2, stale_at)
            .unwrap()
            .consecutive_404,
        0
    );
}

#[test]
fn decay_relevance_guards_strict_admission_receipt_tx_and_status_allowlist() {
    // 1. status_preserves_missing_decay strictly allows only None, 404, and 5xx.
    for status in [None, Some(404), Some(500), Some(502), Some(503), Some(599)] {
        assert!(
            super::super::inspection::status_preserves_missing_decay(status),
            "expected {status:?} to preserve missing decay"
        );
    }
    for status in [
        Some(200),
        Some(202),
        Some(204),
        Some(400),
        Some(401),
        Some(403),
        Some(408),
        Some(429),
        Some(499),
    ] {
        assert!(
            !super::super::inspection::status_preserves_missing_decay(status),
            "expected {status:?} NOT to preserve missing decay"
        );
    }

    // 2. Monotone historical 404 job MUST NOT decay when strict admission is closed
    //    (context.admission_open() == false) OR once bound to a txid (receipt phase).
    let (_dir, config, store, _key, at) = mine_relevance_fixture();
    aged_missing_provenance(&store, 1, at);
    let accounting = accounting::AccountingReadSnapshot::load(&store.db, &config).unwrap();
    let mut context = store
        .remote_work_context(&config, LaneId::Mine, at, &accounting)
        .unwrap();
    assert!(
        store
            .reconciliation_decay_relevant_at(&config, 1, &context, at)
            .unwrap(),
        "open admission + monotone historical bound job without txid must be decay-relevant"
    );

    context.set_admission_open(false);
    assert!(
        !store
            .reconciliation_decay_relevant_at(&config, 1, &context, at)
            .unwrap(),
        "closed strict admission must refuse decay even on monotone older epoch"
    );

    context.set_admission_open(true);
    store
        .db
        .execute(
            "UPDATE operations SET txid=?1 WHERE id=1",
            ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
        )
        .unwrap();
    assert!(
        !store
            .reconciliation_decay_relevant_at(&config, 1, &context, at)
            .unwrap(),
        "receipt-bound operation with txid must never be job-404 decay-relevant"
    );
}

#[test]
fn missing_job_14d_retirement_stops_nonblocking_polls_without_deadlocking_blocked_lanes() {
    let (_dir, mut config, store, _key, at) = mine_relevance_fixture();
    let mut p = store.binding_provenance_at(1, 1, at).unwrap();
    p.bound_since = Some(at - 15 * 86_400);
    p.first_observed_at = at - 15 * 86_400;
    p.consecutive_404 = 2;
    p.observer_authority_epoch = Some(1);
    p.last_status = Some(404);
    p.last_result_at = Some(at - 60);
    store.save_reconciliation_provenance(1, &p).unwrap();
    // Seed job read as 404 with expired local_next_at so normal polling would fire immediately.
    store
        .db
        .execute(
            "UPDATE read_state SET started_at=?1,finished_at=?1,status=404,failures=200,local_next_at=?2,last_http_success_at=NULL WHERE operation_id=1",
            params![at - 86_400 * 10, at - 100],
        )
        .unwrap();
    // Recent strict 2xx on account/identity proves origin reachability.
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO read_state(owner,purpose,resource,retired,failures,in_flight,started_at,finished_at,last_http_success_at,last_success_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('account','identity','account:identity',0,0,0,?1,?1,?1,?1,200,0,0,0)",
            [at - 30],
        )
        .unwrap();

    // 1. Recent job-level 2xx (<7d ago) prevents premature retirement (falls back to 24h decay).
    store
        .db
        .execute(
            "UPDATE read_state SET last_http_success_at=?1 WHERE operation_id=1",
            [at - 2 * 86_400],
        )
        .unwrap();
    let recent_job_ok = store
        .reconciliation_decay_binding_at(1, at)
        .unwrap()
        .unwrap();
    assert!(!recent_job_ok.is_retired());
    assert_eq!(recent_job_ok.cadence(), Some(86_400));

    // 2. Clear recent job-level 2xx -> 14d+ missing job retires cleanly to 0 polls while admission open.
    store
        .db
        .execute(
            "UPDATE read_state SET last_http_success_at=NULL WHERE operation_id=1",
            [],
        )
        .unwrap();
    let retired = store
        .reconciliation_decay_binding_at(1, at)
        .unwrap()
        .unwrap();
    assert!(retired.is_retired());
    assert!(
        store
            .reconciliation_selection(&config, LaneId::Mine, at)
            .unwrap()
            .is_empty(),
        "non-blocking 14d+ retired 404 job must receive 0 background polls"
    );
    assert_eq!(
        store.operation(1).unwrap().unwrap().state,
        "unknown",
        "retirement must never mutate immutable operation state"
    );

    // 3. Inspection, reads projection, and recover triage all project retirement truthfully.
    let accounting = accounting::AccountingReadSnapshot::load(&store.db, &config).unwrap();
    let context = store
        .remote_work_context(&config, LaneId::Mine, at, &accounting)
        .unwrap();
    let obs = store
        .bound_next_observation(&config, 1, &context, at)
        .unwrap();
    assert_eq!(obs["status"], "retired");
    assert_eq!(obs["floor_kind"], "missing_job_retired");
    assert_eq!(obs["cadence_seconds"], 0);
    assert_eq!(obs["polling_retired"], true);
    assert!(obs["not_before"].is_null());

    let insp = store.operation_inspection(&config, &[1], at).unwrap();
    assert_eq!(
        insp[0].reconciliation["cadence_reason"],
        "missing_job_retired"
    );
    assert_eq!(insp[0].reconciliation["cadence_seconds"], 0);
    assert_eq!(
        insp[0].reconciliation["safe_next_action"],
        "inspect_authoritative_recovery"
    );

    let reads = store.reads_projection().unwrap();
    let job_row = reads["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["operation_id"] == 1)
        .expect("job read row");
    assert_eq!(job_row["cadence_reason"], "missing_job_retired");
    assert!(job_row["effective_next_at"].is_null());
    assert_eq!(job_row["next_at"], at - 100);

    let triage = store.uncertainty_triage(&config).unwrap();
    assert_eq!(triage["buckets"]["historical_bound"]["count"], 1);
    assert_eq!(
        triage["buckets"]["historical_bound"]["missing_job_retired_count"],
        1
    );

    config.capabilities.mine.participation.mode = ParticipationMode::Strict;
    config
        .capabilities
        .mine
        .participation
        .max_unresolved_operations = CountLimit::Bounded(1);
    store.runtime_state(&config, false).unwrap();
    let selected_when_blocked = store
        .reconciliation_selection(&config, LaneId::Mine, at)
        .unwrap();
    assert!(
        selected_when_blocked.iter().any(|(id, _)| *id == 1),
        "lane-blocking op must never be starved by 14d+ retirement"
    );
    let reads_blocked = store.reads_projection().unwrap();
    let job_row_blocked = reads_blocked["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["operation_id"] == 1)
        .expect("job read row when strict-blocked");
    assert_ne!(
        job_row_blocked.get("cadence_reason"),
        Some(&json!("missing_job_retired"))
    );
    assert_eq!(job_row_blocked["automatic_eligible"], true);
    let triage_blocked = store.uncertainty_triage(&config).unwrap();
    assert_eq!(
        triage_blocked["buckets"]["historical_bound"]["missing_job_retired_count"],
        0
    );
    let insp_blocked = store.operation_inspection(&config, &[1], at).unwrap();
    assert_eq!(
        insp_blocked[0].reconciliation["cadence_reason"],
        "ordinary_reconciliation"
    );

    config.capabilities.mine.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .mine
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.answer.participation.mode = ParticipationMode::Strict;
    store.runtime_state(&config, false).unwrap();
    let selected_foreign_strict = store
        .reconciliation_selection(&config, LaneId::Mine, at)
        .unwrap();
    assert!(
        selected_foreign_strict.iter().any(|(id, _)| *id == 1),
        "unresolved foreign-lane job blocking an active strict lane must remain selectable"
    );
    let reads_foreign_strict = store.reads_projection().unwrap();
    let job_row_foreign = reads_foreign_strict["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["operation_id"] == 1)
        .expect("job read row under foreign strict lane");
    assert_ne!(
        job_row_foreign.get("cadence_reason"),
        Some(&json!("missing_job_retired"))
    );
    assert_eq!(job_row_foreign["automatic_eligible"], true);
    let triage_foreign_strict = store.uncertainty_triage(&config).unwrap();
    assert_eq!(
        triage_foreign_strict["buckets"]["historical_bound"]["missing_job_retired_count"],
        0
    );
    let insp_foreign = store.operation_inspection(&config, &[1], at).unwrap();
    assert_eq!(
        insp_foreign[0].reconciliation["cadence_reason"],
        "ordinary_reconciliation"
    );

    store.db.execute("DELETE FROM runtime_policy", []).unwrap();
    let reads_no_policy = store.reads_projection().unwrap();
    let job_row_no_policy = reads_no_policy["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["operation_id"] == 1)
        .expect("job read row without runtime_policy");
    assert_ne!(
        job_row_no_policy.get("cadence_reason"),
        Some(&json!("missing_job_retired"))
    );
    let triage_no_policy = store.uncertainty_triage(&config).unwrap();
    assert_eq!(
        triage_no_policy["buckets"]["historical_bound"]["missing_job_retired_count"],
        0
    );
}

#[test]
fn slash_origin_restrictions_respected_across_lookup_cache_batch_projection_and_cleanup() {
    let (_dir, config, mut store) = fixture();
    let authority = format!("{}\n{}", config.network.chain, config.network.address);
    let bare = canonical_origin_for_config(&config).unwrap();
    let (_, slash) = origin_lookup_keys(&bare);
    let at = now();
    let active_bare = at + 300;
    let active_slash = at + 900;
    let resource_slash = at + 700;
    let assignment_slash = at + 600;
    let expired_slash = at - 100_000;

    let key = seed(&store, LaneId::Judge, 1, false);
    let assignment_key = ReadKey::Assignment {
        assignment_id: "asgn-1".into(),
    };
    assert!(store.ensure_read_row(&assignment_key).unwrap());
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,request,generation,revision,created_at,updated_at,binding_revision)
             VALUES (2,'judge','asgn-1','prepared','{}',0,'test',0,0,1)",
            [],
        )
        .unwrap();

    store
        .db
        .execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES(?1,?2,'account_authenticated','*','server_retry_after',?3,10,'r-bare','challenge',1,1)",
            params![authority, bare, active_bare],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES(?1,?2,'account_authenticated','*','retained_legacy_floor',?3,0,'challenge','challenge',1,1)",
            params![authority, slash, active_slash],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES(?1,?2,'resource','job:job-1','server_retry_after',?3,20,'r-job','job',1,0)",
            params![authority, slash, resource_slash],
        )
        .unwrap();
    let public_prefix = serde_json::to_value(Endpoint::ExplorerTx)
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned();
    store
        .db
        .execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES(?1,?2,'resource',?3,'server_retry_after',?4,25,'r-asgn','explorer_tx',1,0)",
            params![
                authority,
                slash,
                format!("{public_prefix}:asgn-1"),
                assignment_slash
            ],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES(?1,?2,'account_authenticated','*','server_retry_after',?3,30,'r-double','challenge',1,1)",
            params![authority, format!("{bare}//"), at + 5_000],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES(?1,?2,'account_authenticated','*','server_retry_after',?3,30,'r-path','challenge',1,1)",
            params![authority, format!("{bare}/v1"), at + 6_000],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES(?1,?2,'legacy_account_effect','*','retained_legacy_floor',?3,0,'old','old',0,1)",
            params![authority, slash, expired_slash],
        )
        .unwrap();

    let (floor, basis, scope) =
        Store::request_floor_in(&store.db, &config, Endpoint::Job, Some("job-1")).unwrap();
    assert_eq!(floor, active_slash);
    assert_eq!(basis, Some("retained_legacy_floor"));
    assert_eq!(scope.as_deref(), Some("account_authenticated"));

    let cache = ReadRestrictionCache::load_for_targets(
        &store.db,
        &config,
        &[ReadRestrictionCache::target_key(Endpoint::Job, "job-1").unwrap()],
    )
    .unwrap();
    assert_eq!(
        cache.floor(Endpoint::Job, Some("job-1")).unwrap(),
        (active_slash, Some("retained_legacy_floor"))
    );

    assert!(store.ensure_read_row(&key).unwrap());
    let server_not_before: i64 = store
        .db
        .query_row(
            "SELECT server_not_before FROM read_state WHERE operation_id=1 AND purpose='job' AND retired=0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(server_not_before, resource_slash);

    let mut pass = ReconciliationPass::default();
    assert!(
        store
            .reconciliation_batch(&config, LaneId::Judge, &mut pass)
            .unwrap()
            .is_empty()
    );

    let proj = store.reads_projection().unwrap();
    let reads = proj["reads"].as_array().unwrap();
    let job_row = reads
        .iter()
        .find(|row| row["operation_id"] == 1)
        .expect("job row");
    assert_eq!(job_row["shared_not_before"], active_slash);
    assert_eq!(job_row["shared_server_not_before"], active_bare);
    assert_eq!(job_row["shared_retained_not_before"], active_slash);
    let assignment_row = reads
        .iter()
        .find(|row| row["purpose"] == "assignment" && row["resource"] == "asgn-1")
        .expect("assignment row");
    assert_eq!(assignment_row["next_at"], assignment_slash);

    store.prune_retained_observation_tables(at).unwrap();
    let remaining_expired: i64 = store
        .db
        .query_row(
            "SELECT COUNT(*) FROM request_restrictions WHERE scope='legacy_account_effect'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(remaining_expired, 0);
    let remaining_active_slash: i64 = store
        .db
        .query_row(
            "SELECT COUNT(*) FROM request_restrictions WHERE origin=?1 AND scope='account_authenticated'",
            [&slash],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(remaining_active_slash, 1);

    store
        .db
        .execute(
            "DELETE FROM request_restrictions WHERE scope='account_authenticated'",
            [],
        )
        .unwrap();
    let cache_resource = ReadRestrictionCache::load_for_targets(
        &store.db,
        &config,
        &[ReadRestrictionCache::target_key(Endpoint::Job, "job-1").unwrap()],
    )
    .unwrap();
    assert_eq!(
        cache_resource.floor(Endpoint::Job, Some("job-1")).unwrap(),
        (resource_slash, Some("server_retry_after"))
    );
    let mut pass2 = ReconciliationPass::default();
    assert!(
        store
            .reconciliation_batch(&config, LaneId::Judge, &mut pass2)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn unusable_reconciliation_2xx_preserves_clocks_failures_and_ingests_restrictions() {
    use std::io::{Read, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);
        let body = r#"{"job_id":"wrong-job","state":"done"}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nRetry-After: 450\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let cred = dir.path().join("key");
    crate::admin::persist(&cred, b"pk_test_unusable_key\n").unwrap();
    let mut config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    config.network.base_url = format!("http://{addr}");
    config.network.credential_file = cred;
    config.capabilities.judge.schedule.retry_seconds = 10;
    config.capabilities.judge.schedule.backoff_max_seconds = 50;
    config.capabilities.judge.schedule.jitter_seconds = 0;
    let store = Store::open(&config).unwrap();
    let key = seed(&store, LaneId::Judge, 1, false);
    store.set_authority_epoch(7).unwrap();
    let at = now();
    let (database_id, _) = store.database_identity().unwrap();

    assert!(
        store
            .reconciliation_claim_at_stamped(&config, LaneId::Judge, &key, at, None, Some((7, 1)))
            .unwrap()
    );
    store
        .db
        .execute(
            "UPDATE read_state SET failures=3, last_http_success_at=100, last_success_at=100 WHERE operation_id=1 AND purpose='job'",
            [],
        )
        .unwrap();

    let protocol = crate::protocol::Protocol::new(&config).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let hosted = rt
        .block_on(protocol.get(
            Endpoint::Job,
            Some("job-1"),
            crate::protocol::ReadDeadline::seconds(5).unwrap(),
            crate::protocol::RequestMeta {
                request_id: "req-unusable-200".into(),
                database_id,
                authority_epoch: 7,
                owner: Some(LaneId::Judge),
                operation_id: Some("1".into()),
                read_key: Some("job:1:1".into()),
                binding_revision: Some(1),
                dispatch_sequence: None,
            },
        ))
        .unwrap();
    server.join().unwrap();
    let restrictions = hosted.restrictions();
    assert_eq!(restrictions.len(), 1);
    let floor_deadline = restrictions[0].not_before();
    assert!(floor_deadline >= at + 450);

    assert!(
        store
            .finish_reconciliation_read(
                &key,
                (7, 1),
                ReconciliationReadCompletion {
                    status: Some(200),
                    category: Some("unusable_response"),
                    complete: true,
                    usable: false,
                },
                &restrictions,
            )
            .unwrap()
    );

    let (status, category, failures, http_ok, ok_at): (
        Option<u16>,
        Option<String>,
        u32,
        Option<i64>,
        Option<i64>,
    ) = store
        .db
        .query_row(
            "SELECT status, failure_category, failures, last_http_success_at, last_success_at
             FROM read_state WHERE operation_id=1 AND purpose='job' AND retired=0",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(status, Some(200));
    assert_eq!(category.as_deref(), Some("unusable_response"));
    assert_eq!(failures, 3);
    assert_eq!(http_ok, Some(100));
    assert_eq!(ok_at, Some(100));
    assert_eq!(
        store
            .request_not_before(&config, Endpoint::Job, Some("job-1"))
            .unwrap(),
        floor_deadline
    );
    let op = store.operation(1).unwrap().unwrap();
    assert_eq!(op.job_id.as_deref(), Some("job-1"));
    assert_eq!(op.persisted_binding_revision.get(), 1);

    assert!(
        store
            .reconciliation_claim_at_stamped(
                &config,
                LaneId::Judge,
                &key,
                floor_deadline + 100,
                None,
                Some((7, 2)),
            )
            .unwrap()
    );
    assert!(
        store
            .finish_reconciliation_read(
                &key,
                (7, 2),
                ReconciliationReadCompletion {
                    status: Some(202),
                    category: None,
                    complete: true,
                    usable: true,
                },
                &[],
            )
            .unwrap()
    );
    let updated_http_ok: Option<i64> = store
        .db
        .query_row(
            "SELECT last_http_success_at FROM read_state WHERE operation_id=1 AND purpose='job' AND retired=0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(updated_http_ok.is_some_and(|ts| ts >= at && ts > 100));
}

#[test]
fn scale_equivalence_256_vs_2560_pending_facts_fixed_per_page_statements_and_bounded_compact() {
    struct SqlReference {
        total: u64,
        current: u64,
        blocker: u64,
        retired_404: u64,
        unbound_unknown: u64,
        acked_unknown: u64,
        closed: u64,
        mine_bg: u64,
        mine_bound: u64,
        bg_retained: u64,
        retained_accounting_ids: usize,
    }
    fn run_scale(total_rows: i64) -> (Value, Value, u64, u64, SqlReference) {
        let (_dir, mut config, store) = fixture();
        config.capabilities.mine.mode = Mode::Active;
        config.capabilities.mine.schedule.each_epoch = true;
        config.capabilities.mine.participation.mode = ParticipationMode::ParticipationFirst;
        config
            .capabilities
            .mine
            .participation
            .max_unresolved_operations = CountLimit::Unbounded;
        config.capabilities.answer.mode = Mode::Active;
        config.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
        config
            .capabilities
            .answer
            .participation
            .max_unresolved_operations = CountLimit::Bounded(1);
        config
            .capabilities
            .answer
            .participation
            .uncertainty_grace_seconds = 0;
        store.db.execute("UPDATE control SET paused=0", []).unwrap();
        store.set_authority_epoch(1).unwrap();
        let at = now();
        store.runtime_state(&config, false).unwrap();
        refresh_mine_observation(&store, &config, 100, 1, at);
        let tx = store.db.unchecked_transaction().unwrap();
        tx.execute(
            "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
             VALUES ('answer',1,1,1,?1,?1,100,?1,0,'fp-ans','{}')",
            [at - 10],
        )
        .unwrap();
        tx.execute(
            "INSERT OR REPLACE INTO read_state(owner,purpose,resource,retired,failures,in_flight,started_at,finished_at,last_http_success_at,last_success_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('account','identity','account:identity',0,0,0,?1,?1,?1,?1,200,0,0,0)",
            [at - 30],
        )
        .unwrap();
        for id in 1..=total_rows {
            let (kind, state, epoch, job_id, txid, updated_at, with_retired_404, acked) = if id == 1
            {
                (
                    "answer",
                    "queued",
                    100u64,
                    Some(format!("job-{id}")),
                    None,
                    at - 60,
                    false,
                    false,
                )
            } else if id == total_rows {
                (
                    "mine",
                    "queued",
                    100u64,
                    Some(format!("job-{id}")),
                    None,
                    at - 30,
                    false,
                    false,
                )
            } else if id % 4 == 0 {
                (
                    "mine",
                    "confirmed",
                    90u64,
                    Some(format!("job-{id}")),
                    Some(format!("{id:064x}")),
                    at - 8 * 3600,
                    false,
                    false,
                )
            } else if id % 4 == 1 {
                (
                    "mine",
                    "unknown",
                    90u64,
                    None,
                    None,
                    at - 2 * 86_400,
                    false,
                    id % 8 == 1,
                )
            } else {
                (
                    "mine",
                    "queued",
                    90u64,
                    Some(format!("job-{id}")),
                    None,
                    at - 16 * 86_400,
                    true,
                    false,
                )
            };
            let request = json!({"solver": {"kind": kind, "epoch": epoch}}).to_string();
            let created_at = updated_at - 10;
            tx.execute(
                "INSERT INTO operations(id,kind,work_key,state,request,job_id,txid,revision,generation,binding_revision,next_at,created_at,updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,'rev',1,1,?8,?9,?10)",
                params![
                    id,
                    kind,
                    format!("{epoch}:{id}"),
                    state,
                    request,
                    job_id,
                    txid,
                    if id == 1 { at + 120 } else { 0 },
                    created_at,
                    updated_at
                ],
            )
            .unwrap();
            let policy = if with_retired_404 {
                json!({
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
                .to_string()
            } else if acked {
                json!({"operator_acknowledged_at": at - 100}).to_string()
            } else {
                "{}".to_owned()
            };
            tx.execute(
                "INSERT INTO operation_evidence(operation_id,policy,blocked_since) VALUES (?1,?2,?3)",
                params![id, policy, created_at],
            )
            .unwrap();
            if job_id.is_some() || txid.is_some() {
                let purpose = if txid.is_some() { "receipt" } else { "job" };
                let remote = txid.as_deref().or(job_id.as_deref()).unwrap();
                let status_code = if with_retired_404 || id == 1 || id == total_rows {
                    404
                } else {
                    200
                };
                tx.execute(
                    "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource,retired,failures,in_flight,started_at,finished_at,status,local_next_at,server_not_before,retained_conservative_floor)
                     VALUES (?1,?2,?3,?4,1,?5,0,2,0,?6,?6,?7,0,0,0)",
                    params![
                        kind,
                        purpose,
                        format!("{id}:1"),
                        id,
                        remote,
                        at - 100,
                        status_code
                    ],
                )
                .unwrap();
            }
        }
        tx.commit().unwrap();
        let sql_total: u64 = store
            .db
            .query_row(
                "SELECT COUNT(*) FROM operations WHERE state IN ('loop_active','generating','generated','prepared','retry','dispatching','queued','unknown','included_pending','confirmed')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let sql_blocker: u64 = store
            .db
            .query_row(
                "SELECT COUNT(*) FROM operations WHERE kind='answer' AND state IN ('dispatching','queued','unknown','included_pending')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let sql_closed: u64 = store
            .db
            .query_row(
                "SELECT COUNT(*) FROM operations WHERE state='confirmed' AND txid IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let sql_unbound: u64 = store
            .db
            .query_row(
                "SELECT COUNT(*) FROM operations WHERE kind='mine' AND state='unknown' AND job_id IS NULL AND txid IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let sql_acked: u64 = store
            .db
            .query_row(
                "SELECT COUNT(*) FROM operations o JOIN operation_evidence e ON e.operation_id=o.id
                 WHERE o.kind='mine' AND o.state='unknown' AND o.job_id IS NULL AND o.txid IS NULL
                   AND json_extract(e.policy,'$.operator_acknowledged_at') IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let sql_retired_404: u64 = store
            .db
            .query_row(
                "SELECT COUNT(*) FROM operations o JOIN operation_evidence e ON e.operation_id=o.id
                 WHERE o.kind='mine' AND o.state='queued' AND o.job_id IS NOT NULL AND o.txid IS NULL
                   AND json_extract(e.policy,'$.reconciliation.consecutive_404')=2",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let sql_mine_bg = sql_closed + sql_unbound + sql_retired_404;
        let sql_mine_bound = sql_closed + sql_retired_404;
        let sql_bg_retained = (sql_unbound - sql_acked) + sql_retired_404;
        let sql_current = sql_total - sql_mine_bg;
        let retained_accounting_ids = accounting::AccountingReadSnapshot::load(&store.db, &config)
            .unwrap()
            .retained_id_count();
        let reference = SqlReference {
            total: sql_total,
            current: sql_current,
            blocker: sql_blocker,
            retired_404: sql_retired_404,
            unbound_unknown: sql_unbound,
            acked_unknown: sql_acked,
            closed: sql_closed,
            mine_bg: sql_mine_bg,
            mine_bound: sql_mine_bound,
            bg_retained: sql_bg_retained,
            retained_accounting_ids,
        };
        let changes_before = store.db.total_changes();
        let (full_res, full_stmts) =
            crate::os::sqlite::count_statements(&store.db, || store.status(&config));
        let full = full_res.unwrap();
        let (compact_res, compact_stmts) =
            crate::os::sqlite::count_statements(&store.db, || store.status_compact(&config));
        let compact = compact_res.unwrap();
        assert_eq!(store.db.total_changes(), changes_before);
        (full, compact, full_stmts, compact_stmts, reference)
    }

    let (full_256, compact_256, full_stmts_256, compact_stmts_256, ref_256) = run_scale(256);
    let (full_2560, compact_2560, full_stmts_2560, compact_stmts_2560, ref_2560) = run_scale(2560);

    for (expected_total, full, compact, reference) in [
        (256u64, &full_256, &compact_256, &ref_256),
        (2560u64, &full_2560, &compact_2560, &ref_2560),
    ] {
        assert!(reference.retained_accounting_ids <= LaneId::COUNT * 3 * HISTORICAL_EXAMPLE_LIMIT);
        assert_eq!(full["pending_work_totals"], compact["pending_work_totals"]);
        assert_eq!(
            full["pending_work_required_read_keys"],
            compact["pending_work_required_read_keys"]
        );
        let totals = &compact["pending_work_totals"];
        assert_eq!(totals["total"], reference.total);
        assert_eq!(totals["total"], expected_total);
        assert_eq!(totals["current"], reference.current);
        assert_eq!(totals["blocker"], reference.blocker);
        assert_eq!(totals["historical_retired_404"], reference.retired_404);
        assert_eq!(
            totals["historical_unbound_unknown"],
            reference.unbound_unknown
        );
        assert_eq!(
            totals["historical_acknowledged_unknown"],
            reference.acked_unknown
        );
        assert_eq!(totals["settlement_window_closed"], reference.closed);
        assert_eq!(totals["nonblocking_background"], reference.mine_bg);
        assert_eq!(totals["background_retained"], reference.bg_retained);
        assert_eq!(totals["by_lane"]["mine"]["background"], reference.mine_bg);
        assert_eq!(totals["by_lane"]["mine"]["bound"], reference.mine_bound);
        assert_eq!(totals["by_lane"]["mine"]["automatic"], 0);
        assert_eq!(
            full["pending_work"].as_array().unwrap().len() as u64,
            expected_total
        );
        assert_eq!(full["pending_work_omitted"], 0);
        let compact_rows = compact["pending_work"].as_array().unwrap();
        let compact_omitted = compact["pending_work_omitted"].as_u64().unwrap();
        assert!(compact_rows.len() <= 64);
        assert_eq!(compact_rows.len() as u64 + compact_omitted, expected_total);
        assert!(
            compact_rows.iter().any(|row| row["operation_id"] == 1),
            "answer current blocker must never be truncated"
        );
        assert!(
            compact_rows
                .iter()
                .any(|row| row["operation_id"] == expected_total as i64),
            "late current mine witness beyond reads page must never be truncated"
        );
        assert!(reference.retired_404 > 0);
        assert!(reference.closed > 0);
        assert!(reference.acked_unknown > 0);
    }

    let extra_pages = 9u64;
    assert!(
        compact_stmts_2560.saturating_sub(compact_stmts_256) <= extra_pages * 3,
        "compact statement count grew per row instead of per page: 256={compact_stmts_256}, 2560={compact_stmts_2560}"
    );
    assert!(
        full_stmts_2560.saturating_sub(full_stmts_256) <= extra_pages * 3,
        "full statement count grew per row instead of per page: 256={full_stmts_256}, 2560={full_stmts_2560}"
    );
}

#[test]
fn automatic_receipt_claim_rechecks_settlement_closure_without_blocking_manual_recovery() {
    let (_dir, mut config, store) = fixture();
    config.capabilities.answer.mode = Mode::Active;
    store.db.execute("UPDATE control SET paused=0", []).unwrap();
    store.set_authority_epoch(1).unwrap();
    store.runtime_state(&config, false).unwrap();
    let updated = 1_700_000_000_i64;
    let generation = store.control().unwrap().generation;
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
             VALUES ('answer',1,?1,1,?2,?2,94,?2,0,'fp-94','{}')",
            params![generation, updated],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,request,txid,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES (1,'answer','90:ans','confirmed','{\"solver\":{\"epoch\":90}}','0xdeadbeef01','rev',?1,1,0,?2,?2)",
            params![generation, updated],
        )
        .unwrap();
    let key = ReadKey::Operation {
        operation_id: 1,
        binding_revision: 1,
        phase: ReadPhase::Receipt,
    };
    let mut pass = ReconciliationPass::default();
    let selected = store
        .reconciliation_selection_in(&config, LaneId::Answer, updated + 21_599, &mut pass)
        .unwrap();
    assert_eq!(selected, vec![(1, ReconciliationService::Recent)]);
    assert!(
        !store
            .reconciliation_claim_with_pass(
                &config,
                LaneId::Answer,
                &key,
                ReconciliationClaim {
                    at: updated + 21_600,
                    service: Some(ReconciliationService::Recent),
                    flight: Some((1, 1)),
                    allow_closed_settlement: false,
                    automatic: true,
                    witnesses: None,
                },
                &mut pass,
                None,
            )
            .unwrap()
    );
    assert!(
        !store
            .reconciliation_claim_at_stamped(
                &config,
                LaneId::Answer,
                &key,
                updated + 21_600,
                None,
                Some((1, 2)),
            )
            .unwrap()
    );
    let in_flight: i64 = store
        .db
        .query_row(
            "SELECT COUNT(*) FROM read_state WHERE operation_id=1 AND in_flight=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(in_flight, 0);
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO schedule(kind,next_at,served_in_round) VALUES('reconciliation:answer',?1,0),('reconciliation:fair:answer',?1,0)",
            [updated + 21_700],
        )
        .unwrap();
    assert!(
        !store
            .manual_recovery_read_started_at(
                &config,
                LaneId::Answer,
                &key,
                updated + 21_600,
                (1, 3),
            )
            .unwrap()
    );
    store
        .db
        .execute(
            "DELETE FROM schedule WHERE kind IN ('reconciliation:answer','reconciliation:fair:answer')",
            [],
        )
        .unwrap();
    assert!(
        store
            .manual_recovery_read_started_at(
                &config,
                LaneId::Answer,
                &key,
                updated + 21_600,
                (1, 3),
            )
            .unwrap()
    );
    let reserved: i64 = store
        .db
        .query_row(
            "SELECT next_at FROM schedule WHERE kind='reconciliation:answer'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(reserved > updated + 21_600);
}

#[test]
fn strict_foreign_blockers_beyond_sample_limit_count_exactly_in_totals() {
    let (_dir, mut config, store) = fixture();
    config.capabilities.mine.mode = Mode::Active;
    config.capabilities.mine.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .mine
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.answer.participation.mode = ParticipationMode::Strict;
    store.db.execute("UPDATE control SET paused=0", []).unwrap();
    store.set_authority_epoch(1).unwrap();
    let at = now();
    store.runtime_state(&config, false).unwrap();
    refresh_mine_observation(&store, &config, 100, 1, at);
    for id in 1..=21_i64 {
        store
            .db
            .execute(
                "INSERT INTO operations(id,kind,work_key,state,request,revision,generation,binding_revision,next_at,created_at,updated_at)
                 VALUES (?1,'mine',?2,'unknown','{\"solver\":{\"kind\":\"mine\",\"epoch\":90}}','rev',1,1,0,?3,?3)",
                params![id, format!("90:{id}"), at - 1000],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO operation_evidence(operation_id,policy,blocked_since) VALUES (?1,'{}',?2)",
                params![id, at - 1000],
            )
            .unwrap();
    }
    let compact = store.status_compact(&config).unwrap();
    let full = store.status(&config).unwrap();
    assert_eq!(
        compact["participation"]["lanes"]["answer"]["required_release"],
        21
    );
    assert_eq!(
        compact["participation"]["lanes"]["answer"]["blocker_ids"]
            .as_array()
            .unwrap()
            .len(),
        HISTORICAL_EXAMPLE_LIMIT
    );
    assert_eq!(
        compact["participation"]["lanes"]["answer"]["blocker_ids_truncated"],
        true
    );
    assert_eq!(compact["pending_work_totals"]["blocker"], 21);
    assert_eq!(full["pending_work_totals"]["blocker"], 21);
    assert_eq!(compact["pending_work_totals"], full["pending_work_totals"]);
    assert!(
        accounting::AccountingReadSnapshot::load(&store.db, &config)
            .unwrap()
            .retained_id_count()
            <= LaneId::COUNT * 3 * HISTORICAL_EXAMPLE_LIMIT
    );
}

#[test]
fn distinct_historical_answer_epochs_batch_retry_policy_per_page() {
    fn run_distinct_answers(total_rows: i64) -> (Value, Value, u64, u64) {
        let (_dir, mut config, store) = fixture();
        config.capabilities.answer.mode = Mode::Active;
        config.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
        config
            .capabilities
            .answer
            .participation
            .max_unresolved_operations = CountLimit::Unbounded;
        config
            .capabilities
            .answer
            .participation
            .retry_uncertain_answers = true;
        config
            .capabilities
            .answer
            .participation
            .max_answer_attempts_per_epoch = 2;
        store.db.execute("UPDATE control SET paused=0", []).unwrap();
        store.set_authority_epoch(1).unwrap();
        let at = now();
        store.runtime_state(&config, false).unwrap();
        let latest_epoch = total_rows as u64 + 100;
        let tx = store.db.unchecked_transaction().unwrap();
        tx.execute(
            "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
             VALUES ('answer',1,1,1,?1,?1,?2,?1,0,'fp-latest','{}')",
            params![at - 10, latest_epoch as i64],
        )
        .unwrap();
        for id in 1..=total_rows {
            let epoch = id as u64;
            tx.execute(
                "INSERT INTO operations(id,kind,work_key,state,request,payload,revision,generation,binding_revision,next_at,created_at,updated_at)
                 VALUES (?1,'answer',?2,'unknown',?3,'{\"answer\":\"draft\"}','rev',1,1,0,?4,?4)",
                params![
                    id,
                    format!("{epoch}:fp-{id}"),
                    json!({"solver": {"kind": "answer", "epoch": epoch}}).to_string(),
                    at - 2 * 86_400
                ],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO operation_evidence(operation_id,dispatch_sequence,policy,blocked_since) VALUES (?1,?1,'{}',?2)",
                params![id, at - 2 * 86_400],
            )
            .unwrap();
        }
        tx.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,txid,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES (?1,'answer','1:accepted','final','{\"solver\":{\"kind\":\"answer\",\"epoch\":1}}','0xabc1','rev',1,1,0,?2,?2)",
            params![total_rows + 1, at - 86_400],
        )
        .unwrap();
        tx.commit().unwrap();
        let (compact_res, compact_stmts) =
            crate::os::sqlite::count_statements(&store.db, || store.status_compact(&config));
        let (triage_res, triage_stmts) =
            crate::os::sqlite::count_statements(&store.db, || store.uncertainty_triage(&config));
        (
            compact_res.unwrap(),
            triage_res.unwrap(),
            compact_stmts,
            triage_stmts,
        )
    }

    let (compact_256, triage_256, compact_stmts_256, triage_stmts_256) = run_distinct_answers(256);
    let (compact_2560, triage_2560, compact_stmts_2560, triage_stmts_2560) =
        run_distinct_answers(2560);

    assert_eq!(
        compact_256["pending_work_totals"]["historical_unbound_unknown"],
        1
    );
    assert_eq!(
        compact_2560["pending_work_totals"]["historical_unbound_unknown"],
        1
    );
    assert_eq!(
        triage_256["buckets"]["historical_unbound_unacknowledged"]["count"],
        1
    );
    assert_eq!(
        triage_2560["buckets"]["historical_unbound_unacknowledged"]["count"],
        1
    );
    let extra_pages = 9u64;
    assert!(
        compact_stmts_2560.saturating_sub(compact_stmts_256) <= extra_pages * 5,
        "distinct historical Answer epochs grew per row in compact status: 256={compact_stmts_256}, 2560={compact_stmts_2560}"
    );
    assert!(
        triage_stmts_2560.saturating_sub(triage_stmts_256) <= extra_pages * 5,
        "distinct historical Answer epochs grew per row in triage: 256={triage_stmts_256}, 2560={triage_stmts_2560}"
    );
}

#[test]
fn judge_absent_or_incomplete_inventory_never_marks_bound_404_reads_historical() {
    let (_dir, mut config, store) = fixture();
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.judge.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .judge
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .judge
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    store.db.execute("UPDATE control SET paused=0", []).unwrap();
    store.set_authority_epoch(1).unwrap();
    store.runtime_state(&config, false).unwrap();
    let at = now();
    for id in 1..=4_i64 {
        seed(&store, LaneId::Judge, id, true);
        store
            .db
            .execute(
                "UPDATE operations SET created_at=?1, updated_at=?1 WHERE id=?2",
                params![at - 60, id],
            )
            .unwrap();
    }
    let assert_unclassified = |status: &Value, reads: &Value| {
        for id in 1..=4_i64 {
            let read_row = reads["reads"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["operation_id"] == id)
                .expect("bound read row");
            assert_eq!(read_row["historical"], false);
            let status_read = status["reads"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["operation_id"] == id)
                .expect("status bound read row");
            assert_eq!(status_read["historical"], false);
            let work_row = status["pending_work"]
                .as_array()
                .unwrap()
                .iter()
                .find(|w| w["operation_id"] == id)
                .expect("pending_work row");
            assert_eq!(work_row["historical"], false);
        }
    };
    assert_unclassified(
        &store.status_compact(&config).unwrap(),
        &store.reads_projection().unwrap(),
    );
    let stamp = AdmissionStampSnapshot {
        account_generation: store.control().unwrap().generation,
        lane_control_revision: 0,
        authority_epoch: 1,
        lane_config_revision: config.lane_revision(LaneId::Judge).unwrap(),
    };
    let observed_at = now();
    store
        .record_lane_participation(
            LaneId::Judge,
            &stamp,
            &json!({
                "source": "validated_assignment_inventory",
                "observed_at": observed_at,
                "valid_until": observed_at + 300,
                "completeness": "bounded_partial",
                "negative_proof": null,
                "observed_opportunities": 0,
                "eligible_candidates": 0,
                "exclusions": {},
                "locally_judgeable": false,
                "excluded_work": [],
                "excluded_work_truncated": false
            }),
        )
        .unwrap();
    assert_unclassified(
        &store.status_compact(&config).unwrap(),
        &store.reads_projection().unwrap(),
    );
    store
        .record_lane_participation(
            LaneId::Judge,
            &stamp,
            &json!({
                "source": "validated_assignment_inventory",
                "observed_at": observed_at,
                "valid_until": observed_at + 300,
                "completeness": "bounded_partial",
                "negative_proof": null,
                "observed_opportunities": 1,
                "eligible_candidates": 1,
                "exclusions": {},
                "locally_judgeable": true,
                "excluded_work": [],
                "excluded_work_truncated": false
            }),
        )
        .unwrap();
    assert_unclassified(
        &store.status_compact(&config).unwrap(),
        &store.reads_projection().unwrap(),
    );
    store
        .record_lane_participation(
            LaneId::Judge,
            &stamp,
            &json!({
                "source": "validated_assignment_inventory",
                "observed_at": observed_at,
                "valid_until": observed_at + 300,
                "completeness": "complete",
                "negative_proof": "single_page_request_start",
                "observed_opportunities": 0,
                "eligible_candidates": 0,
                "exclusions": {},
                "locally_judgeable": false,
                "excluded_work": [],
                "excluded_work_truncated": false
            }),
        )
        .unwrap();
    let proven_status = store.status_compact(&config).unwrap();
    let proven_reads = store.reads_projection().unwrap();
    for id in 1..=4_i64 {
        let read_row = proven_reads["reads"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["operation_id"] == id)
            .expect("proven bound read row");
        assert_eq!(read_row["historical"], true);
        assert_eq!(read_row["nonblocking_for_fresh_work"], true);
        let work_row = proven_status["pending_work"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["operation_id"] == id)
            .expect("proven pending_work row");
        assert_eq!(work_row["historical"], true);
        assert_eq!(work_row["nonblocking_for_fresh_work"], true);
    }
}

#[test]
fn transient_effect_in_flight_preserves_404_retirement_and_background_while_real_blockers_still_close()
 {
    let (_dir, mut config, store, _key, at) = mine_relevance_fixture();
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.judge.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .judge
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .judge
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    store.runtime_state(&config, false).unwrap();

    // Seed op #1 (Mine, historical epoch) as a 15-day-old 404 retired bound job.
    let mut p = store.binding_provenance_at(1, 1, at).unwrap();
    p.bound_since = Some(at - 15 * 86_400);
    p.first_observed_at = at - 15 * 86_400;
    p.consecutive_404 = 2;
    p.observer_authority_epoch = Some(1);
    p.last_status = Some(404);
    p.last_result_at = Some(at - 60);
    store.save_reconciliation_provenance(1, &p).unwrap();
    store
        .db
        .execute(
            "UPDATE read_state SET started_at=?1,finished_at=?1,status=404,failures=200,local_next_at=?2,last_http_success_at=NULL WHERE operation_id=1",
            params![at - 86_400 * 10, at - 100],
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

    // Baseline before live write: op #1 is retired.
    assert!(
        store
            .reconciliation_decay_binding_at(1, at)
            .unwrap()
            .unwrap()
            .is_retired()
    );

    // Live cross-lane judge operation currently dispatching (2s old).
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,request,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES (2098,'judge','204:live-judge','dispatching','{\"solver\":{\"kind\":\"judge\",\"epoch\":204}}',?1,1,1,0,?2,?2)",
            params![config.lane_revision(LaneId::Judge).unwrap(), at - 2],
        )
        .unwrap();

    // 1. Under transient effect_in_flight (unbounded participation_first):
    //    - Real dispatch admission stays fenced (`allowed=false`, `reason=effect_in_flight`).
    //    - 14d+ 404 retirement & retained_background MUST NOT collapse to 0.
    //    - Live reconciliation MUST NOT schedule the retired 404 job.
    //    - Triage MUST isolate #2098 in `live_dispatching` (not `current_unbound`) and keep `retired_bound_count=1`.
    let status = store.status_compact(&config).unwrap();
    assert_eq!(status["participation"]["lanes"]["mine"]["allowed"], false);
    assert_eq!(
        status["participation"]["lanes"]["mine"]["reason"],
        "effect_in_flight"
    );
    assert_eq!(status["pending_work_totals"]["historical_retired_404"], 1);
    assert!(
        status["pending_work_totals"]["background_retained"]
            .as_u64()
            .unwrap()
            >= 1,
        "retained_background collapsed during live write: {status}"
    );
    assert!(
        store
            .reconciliation_selection(&config, LaneId::Mine, at)
            .unwrap()
            .is_empty(),
        "retired 14d+ 404 job was scheduled for active polling during live write"
    );
    let triage = store.uncertainty_triage(&config).unwrap();
    assert_eq!(triage["in_flight_count"], 1);
    assert_eq!(triage["buckets"]["live_dispatching"]["count"], 1);
    assert_eq!(triage["buckets"]["current_unbound"]["count"], 0);
    assert_eq!(triage["retired_bound_count"], 1);
    assert_eq!(
        triage["actionable_count"].as_u64().unwrap() + triage["retained_count"].as_u64().unwrap(),
        triage["total_unresolved"].as_u64().unwrap()
    );

    // 2. Negative control (W1-03): overdue dispatching row OR stopped controller MUST NOT be reported
    //    as live_dispatching (stays actionable in current_unbound).
    store
        .db
        .execute(
            "UPDATE operations SET updated_at=?1 WHERE id=2098",
            [at - 600],
        )
        .unwrap();
    let overdue_triage = store.uncertainty_triage(&config).unwrap();
    assert_eq!(overdue_triage["in_flight_count"], 0);
    assert_eq!(overdue_triage["buckets"]["live_dispatching"]["count"], 0);
    assert_eq!(overdue_triage["buckets"]["current_unbound"]["count"], 1);
    store
        .db
        .execute(
            "UPDATE operations SET updated_at=?1 WHERE id=2098",
            [at - 2],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE runtime_state SET controller_stopped=1 WHERE singleton=1",
            [],
        )
        .unwrap();
    let stopped_triage = store.uncertainty_triage(&config).unwrap();
    assert_eq!(stopped_triage["in_flight_count"], 0);
    assert_eq!(stopped_triage["buckets"]["live_dispatching"]["count"], 0);
    assert_eq!(stopped_triage["buckets"]["current_unbound"]["count"], 1);
    store
        .db
        .execute(
            "UPDATE runtime_state SET controller_stopped=0 WHERE singleton=1",
            [],
        )
        .unwrap();

    // Helper (W1-10): refresh Mine's runtime_policy lane_revision AND stamped observation provenance
    // so every negative control isolates the tested structural policy rather than missing provenance.
    let mut obs_seq = 2_u64;
    let mut refresh_mine_provenance = |cfg: &Config| {
        store.runtime_state(cfg, false).unwrap();
        refresh_mine_observation(&store, cfg, 10, obs_seq, at);
        obs_seq += 1;
        let acc = accounting::AccountingReadSnapshot::load(&store.db, cfg).unwrap();
        let ctx = store
            .remote_work_context(cfg, LaneId::Mine, at, &acc)
            .unwrap();
        assert!(
            ctx.has_decay_provenance(),
            "test fixture must retain valid decay_provenance after policy update"
        );
    };

    // 3. Negative control: simultaneous real structural blocker (Strict mode) MUST still close capacity.
    let mut strict_cfg = config.clone();
    strict_cfg.capabilities.mine.participation.mode = ParticipationMode::Strict;
    refresh_mine_provenance(&strict_cfg);
    let strict_status = store.status_compact(&strict_cfg).unwrap();
    assert_eq!(
        strict_status["participation"]["lanes"]["mine"]["structural_blocker"],
        "account_uncertainty"
    );
    assert_eq!(
        strict_status["pending_work_totals"]["historical_retired_404"], 0,
        "Strict blocker must not be hidden by transient effect_in_flight"
    );

    // 4. Negative control: Mine finite capacity 2 with 1 existing Mine obligation is OPEN (retired=1),
    //    then introducing a 2nd same-lane Mine dispatching op exhausts finite capacity (retired=0).
    let mut finite_cfg = config.clone();
    finite_cfg
        .capabilities
        .mine
        .participation
        .max_unresolved_operations = CountLimit::Bounded(2);
    refresh_mine_provenance(&finite_cfg);
    // Delete judge dispatch briefly so baseline has 1 Mine obligation < capacity 2 -> retired=1.
    store
        .db
        .execute("DELETE FROM operations WHERE id=2098", [])
        .unwrap();
    let finite_open = store.status_compact(&finite_cfg).unwrap();
    assert_eq!(
        finite_open["pending_work_totals"]["historical_retired_404"], 1,
        "positive baseline with 1 obligation < capacity 2 must keep 404 job retired"
    );
    // Now add same-lane Mine dispatching op -> active=2 == capacity 2 -> closes capacity!
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,request,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES (2099,'mine','205:m-disp','dispatching','{\"solver\":{\"kind\":\"mine\",\"epoch\":205}}',?1,1,1,0,?2,?2)",
            params![finite_cfg.lane_revision(LaneId::Mine).unwrap(), at - 2],
        )
        .unwrap();
    let finite_full = store.status_compact(&finite_cfg).unwrap();
    assert_eq!(
        finite_full["pending_work_totals"]["historical_retired_404"], 0,
        "Finite capacity blocker must not be hidden by transient effect_in_flight"
    );
    store
        .db
        .execute("DELETE FROM operations WHERE id=2099", [])
        .unwrap();

    // 5. Negative control: simultaneous lane pause MUST still close capacity (with fresh provenance).
    refresh_mine_provenance(&config);
    store
        .db
        .execute("UPDATE lane_control SET paused=1 WHERE lane='mine'", [])
        .unwrap();
    let paused_status = store.status_compact(&config).unwrap();
    assert_eq!(
        paused_status["pending_work_totals"]["historical_retired_404"], 0,
        "Lane pause blocker must not be hidden by transient effect_in_flight"
    );
}

#[test]
fn wave2_effective_read_backoff_cap_parity_across_live_failure_and_reschedule() {
    let (_dir, config, store, key, _at) = mine_relevance_fixture();
    let cfg_cap = config.schedule(LaneId::Mine).backoff_max_seconds;
    assert!(cfg_cap < 3600, "test expects configured cap < 1h");

    // 1. Direct helper checks across bound vs non-bound purposes.
    assert_eq!(effective_read_backoff_cap("job", 15, cfg_cap), cfg_cap);
    assert_eq!(effective_read_backoff_cap("job", 16, cfg_cap), 3600);
    assert_eq!(effective_read_backoff_cap("job", 63, cfg_cap), 3600);
    assert_eq!(effective_read_backoff_cap("receipt", 64, cfg_cap), 14_400);
    assert_eq!(
        effective_read_backoff_cap("discovery", 64, cfg_cap),
        cfg_cap
    );
    assert_eq!(effective_read_backoff_cap("identity", 64, cfg_cap), cfg_cap);
    assert_eq!(
        effective_read_backoff_cap("assignment", 64, cfg_cap),
        cfg_cap
    );

    // 2. Live fail_read at failures=15->16 and 63->64 matches reschedule_all_reads identically.
    let base = config.schedule(LaneId::Mine).retry_seconds;
    let jitter = config.schedule(LaneId::Mine).jitter_seconds;
    for (pre_failures, expected_cap) in [(15u32, 3600u64), (63u32, 14_400u64)] {
        store
            .db
            .execute(
                "UPDATE read_state SET failures=?1, in_flight=1, retired=0, local_next_at=0, server_not_before=0, retained_conservative_floor=0
                 WHERE operation_id=1",
                [pre_failures],
            )
            .unwrap();
        let before_fail = now();
        store.fail_read(&key, base, cfg_cap, jitter).unwrap();
        let (live_next_at, last_failure_at, recorded_failures): (i64, i64, u32) = store
            .db
            .query_row(
                "SELECT local_next_at, last_failure_at, failures FROM read_state WHERE operation_id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(recorded_failures, pre_failures + 1);
        assert!(last_failure_at >= before_fail);
        let expected_min = last_failure_at + expected_cap as i64;
        let expected_max = last_failure_at + (expected_cap + jitter + 1) as i64;
        assert!(
            live_next_at >= expected_min && live_next_at <= expected_max,
            "live fail_read at failures={recorded_failures} produced {live_next_at}, expected [{expected_min}, {expected_max}]"
        );

        // Reschedule must apply the same extended cap (max jitter + 1 conservative floor).
        store.reschedule_all_reads(&config).unwrap();
        let rescheduled_next_at: i64 = store
            .db
            .query_row(
                "SELECT local_next_at FROM read_state WHERE operation_id=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let exact_rescheduled =
            last_failure_at + read_delay(recorded_failures, base, expected_cap, jitter) as i64 + 1;
        assert_eq!(rescheduled_next_at, exact_rescheduled);
    }

    // 3. Discovery read with 64 failures stays bounded by configured discovery cap on reschedule.
    let disc_key = ReadKey::Discovery {
        lane: LaneId::Mine,
        source: DiscoverySource::Challenge,
    };
    store.read_started(&disc_key).unwrap();
    store
        .db
        .execute(
            "UPDATE read_state SET failures=63, in_flight=1 WHERE owner='mine' AND purpose='discovery'",
            [],
        )
        .unwrap();
    let disc_base = config
        .schedule(LaneId::Mine)
        .discovery_retry_seconds
        .unwrap_or(base);
    let disc_cap = config
        .schedule(LaneId::Mine)
        .discovery_backoff_max_seconds
        .unwrap_or(cfg_cap);
    store
        .fail_read(&disc_key, disc_base, disc_cap, jitter)
        .unwrap();
    store.reschedule_all_reads(&config).unwrap();
    let (disc_next, disc_failed_at): (i64, i64) = store
        .db
        .query_row(
            "SELECT local_next_at, last_failure_at FROM read_state WHERE owner='mine' AND purpose='discovery'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(
        disc_next <= disc_failed_at + (disc_cap + jitter + 1) as i64,
        "discovery read must never inherit extended bound-read cap: delta={}",
        disc_next - disc_failed_at
    );
}

#[test]
fn wave5_historical_witness_ring_bounds_eviction_and_non_open_cleanup() {
    use crate::store::{
        HistoricalReceiptTimestamps, HistoricalReceiptWitnessKey, HistoricalReceiptWitnessRing,
        MAX_HISTORICAL_RECEIPT_WITNESSES,
    };

    let mut ring = HistoricalReceiptWitnessRing::default();
    let base_key = |op_id: i64, rev: i64| HistoricalReceiptWitnessKey {
        operation_id: op_id,
        binding_revision: rev,
        txid: format!("0x{:064x}", op_id),
        authority_epoch: 10,
        control_generation: 1,
        lane_revision: "rev-a".to_owned(),
    };
    let ts = |completed: i64| HistoricalReceiptTimestamps {
        started_at: completed - 1,
        finished_at: completed,
        last_http_success_at: completed,
        last_success_at: completed,
        now_at: completed,
    };

    // Insert 256 witnesses with distinct completion times + ties to verify deterministic eviction
    // (oldest-completion then smallest operation_id).
    for id in 1..=MAX_HISTORICAL_RECEIPT_WITNESSES as i64 {
        let completed = if id <= 2 { 100 } else { 100 + id };
        assert!(ring.record_open_receipt(
            LaneId::Answer,
            base_key(id, 1),
            ts(completed),
            id as u64,
        ));
        assert_eq!(ring.get(id).unwrap().repeats, 1);
    }
    assert_eq!(ring.len(), MAX_HISTORICAL_RECEIPT_WITNESSES);

    // 257th insert must evict op_id=1 (oldest completed=100, smallest id=1 vs id=2).
    assert!(ring.record_open_receipt(LaneId::Answer, base_key(999, 1), ts(5_000), 999));
    assert_eq!(ring.len(), MAX_HISTORICAL_RECEIPT_WITNESSES);
    assert!(
        ring.get(1).is_none(),
        "oldest smallest op_id=1 must be evicted"
    );
    assert!(
        ring.get(2).is_some(),
        "tied older op_id=2 stays over op_id=1"
    );
    assert!(ring.get(999).is_some());

    // Begin automatic flight on op_id=2 -> active witness removed while in-flight,
    // repeated confirmed open-receipt increments repeats 1 -> 2 -> 3.
    ring.record_in_flight_start(2, 1, 2001, true);
    assert!(ring.get(2).is_none());
    assert!(ring.record_open_receipt(LaneId::Answer, base_key(2, 1), ts(5_100), 2001));
    assert_eq!(ring.get(2).unwrap().repeats, 2);
    ring.record_in_flight_start(2, 1, 2002, true);
    assert!(ring.record_open_receipt(LaneId::Answer, base_key(2, 1), ts(5_200), 2002));
    assert_eq!(ring.get(2).unwrap().repeats, 3);

    // Non-open completion (failure/cancel/final/unresolved) drops prior and NEVER grows ring.
    let len_before = ring.len();
    ring.record_in_flight_start(2, 1, 2003, true);
    ring.finish_non_open(2, 1, 2003);
    assert_eq!(ring.len(), len_before - 1);
    assert!(ring.get(2).is_none());

    // Binding revision change carries zero prior repeats.
    assert!(ring.record_open_receipt(LaneId::Answer, base_key(2, 1), ts(5_300), 2004));
    ring.record_in_flight_start(2, 2, 2005, true);
    assert!(ring.record_open_receipt(LaneId::Answer, base_key(2, 2), ts(5_400), 2005));
    assert_eq!(ring.get(2).unwrap().repeats, 1);
}

#[test]
fn wave5_c5_historical_open_receipt_bypass_both_exits_automatic_bool_and_promotion() {
    use crate::store::{
        HistoricalReceiptTimestamps, HistoricalReceiptWitnessKey, HistoricalReceiptWitnessRing,
        ReconciliationSelectionMeta,
    };

    let (_dir, mut config, store) = fixture();
    let lane = LaneId::Answer;
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    store.db.execute("UPDATE control SET paused=0", []).unwrap();
    let lane_rev = config.lane_revision(lane).unwrap();
    let control = store.control().unwrap();
    let t0 = now();
    let authority_epoch: u64 = 42;
    let txid = "a".repeat(64);
    let ts_at = |completed: i64| HistoricalReceiptTimestamps {
        started_at: completed - 2,
        finished_at: completed,
        last_http_success_at: completed,
        last_success_at: completed,
        now_at: completed,
    };

    // Seed authority_epoch, runtime_policy, and genuine stamped observation at epoch 200
    // via `observe_lane` (so epoch 195 is monotone-historical with full decay provenance).
    store.set_authority_epoch(authority_epoch).unwrap();
    store.runtime_state(&config, false).unwrap();
    let admission = AdmissionStampSnapshot {
        account_generation: control.generation,
        lane_control_revision: store
            .db
            .query_row(
                "SELECT control_revision FROM lane_control WHERE lane='answer'",
                [],
                |r| r.get(0),
            )
            .unwrap(),
        authority_epoch,
        lane_config_revision: lane_rev.clone(),
    };
    assert!(
        store
            .observe_lane(
                lane,
                LaneObservationStamp {
                    authority_epoch,
                    generation: control.generation,
                    request_sequence: 1,
                    started_at: t0,
                    completed_at: t0,
                },
                LaneObservation {
                    epoch: 200,
                    answered: false,
                    fingerprint: "fp200",
                    challenge: &json!({}),
                },
                &admission,
            )
            .unwrap()
    );

    // Seed an op in `confirmed` state with a historical bound epoch (195 < 200), txid,
    // and valid committed receipt read_state at t0.
    let op_id: i64 = 1;
    store
        .db
        .execute(
            "INSERT INTO operations
             (id, kind, work_key, state, request, txid, generation, revision,
              next_at, created_at, updated_at, binding_revision)
             VALUES (?1, 'answer', 'hist-key-195', 'confirmed', ?2, ?3, ?4, ?5,
                     0, ?6, ?6, 1)",
            rusqlite::params![
                op_id,
                json!({"solver":{"epoch":195}}).to_string(),
                txid,
                control.generation,
                lane_rev,
                t0 - 120,
            ],
        )
        .unwrap();
    let op = store.operation(op_id).unwrap().unwrap();
    let read_resource = format!("{}:1", op.id);
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO read_state
             (owner, purpose, resource, operation_id, binding_revision, remote_resource, retired,
              failures, in_flight, started_at, finished_at, last_http_success_at, last_success_at,
              status, local_next_at, server_not_before, retained_conservative_floor)
             VALUES ('answer', 'receipt', ?1, ?2, 1, ?3, 0,
                     0, 0, ?4, ?5, ?5, ?5,
                     200, 0, 0, 0)",
            rusqlite::params![read_resource, op.id, txid, t0 - 2, t0],
        )
        .unwrap();
    let key = ReadKey::Operation {
        operation_id: op.id,
        binding_revision: 1,
        phase: ReadPhase::Receipt,
    };
    let witness_key = HistoricalReceiptWitnessKey {
        operation_id: op.id,
        binding_revision: 1,
        txid: txid.clone(),
        authority_epoch,
        control_generation: control.generation,
        lane_revision: lane_rev.clone(),
    };
    store
        .save_reconciliation_provenance(
            op.id,
            &ReconciliationProvenance {
                binding_revision: 1,
                bound_since: Some(t0 - 120),
                first_observed_at: t0 - 120,
                consecutive_404: 0,
                last_result_at: Some(t0),
                last_status: Some(200),
                observer_authority_epoch: Some(authority_epoch),
                active_request_sequence: None,
            },
        )
        .unwrap();

    // 1. Repeated `confirmed` status WITHOUT a verified historical open-receipt witness must NOT be delayed.
    let empty_ring = HistoricalReceiptWitnessRing::default();
    let mut pass = ReconciliationPass::default();
    let selected = store
        .reconciliation_plan_filtered_with_history(
            &config,
            lane,
            &mut pass,
            0,
            None,
            Some(&empty_ring),
            None,
        )
        .unwrap();
    assert_eq!(
        selected.len(),
        1,
        "unwitnessed confirmed row must stay ordinary"
    );

    // 2. With a valid verified witness (repeats=1 -> +301s), BOTH Decay::Ordinary exits are bypassed
    // AFTER acquiring real admission/strict-release facts, delaying selection at t0+100 without
    // mutating op.next_at / read_state floors / retired.
    let mut ring = HistoricalReceiptWitnessRing::default();
    assert!(ring.record_open_receipt(lane, witness_key.clone(), ts_at(t0), 11));
    assert_eq!(ring.get(op.id).unwrap().repeats, 1);
    let mut pass = ReconciliationPass::default();
    let mut meta = ReconciliationSelectionMeta::default();
    let delayed = store
        .reconciliation_selection_filtered_in(
            &config,
            lane,
            t0 + 100,
            &mut pass,
            0,
            None,
            Some(&ring),
            Some(&mut meta),
        )
        .unwrap();
    assert!(
        delayed.is_empty(),
        "repeats=1 witness must delay at t0+100 (until t0+301)"
    );
    assert_eq!(meta.delayed_historical, vec![(op.id, t0 + 301)]);
    assert!(meta.promoted_ops.is_empty());

    // Confirm op.next_at and read_state floors/retired were NOT mutated to encode the tier.
    let op_next_at: i64 = store
        .db
        .query_row("SELECT next_at FROM operations WHERE id=?1", [op.id], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(op_next_at, 0);
    let (rs_next, rs_ret): (i64, i64) = store
        .db
        .query_row(
            "SELECT local_next_at, retired FROM read_state WHERE operation_id=?1",
            [op.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((rs_next, rs_ret), (0, 0));

    // Exact boundary: t0+300 still delayed; t0+301 eligible!
    let mut pass = ReconciliationPass::default();
    assert!(
        store
            .reconciliation_selection_filtered_in(
                &config,
                lane,
                t0 + 300,
                &mut pass,
                0,
                None,
                Some(&ring),
                None,
            )
            .unwrap()
            .is_empty(),
        "repeats=1 must still be delayed at exact t0+300"
    );
    let mut pass = ReconciliationPass::default();
    let due_301 = store
        .reconciliation_selection_filtered_in(
            &config,
            lane,
            t0 + 301,
            &mut pass,
            0,
            None,
            Some(&ring),
            None,
        )
        .unwrap();
    assert_eq!(
        due_301.len(),
        1,
        "repeats=1 must become due at exact t0+301"
    );

    // 3. Explicit `automatic: bool` (N-L1):
    //    - automatic=true denies claim before t0+301,
    //    - manual/once (`automatic=false`) bypasses elective delay and claims immediately!
    let mut pass = ReconciliationPass::default();
    let mut promoted_flag = false;
    let auto_claim = store
        .reconciliation_read_claimed_with_history(
            &config,
            lane,
            &key,
            ReconciliationService::Recent,
            (authority_epoch, 12),
            Some(&ring),
            &mut pass,
            Some(&mut promoted_flag),
        )
        .unwrap();
    assert!(
        !auto_claim,
        "automatic=true claim must honor active historical tier"
    );
    assert!(!promoted_flag);

    // Manual recovery (`automatic=false`) bypasses the elective tier immediately.
    let manual_claim = store
        .manual_recovery_read_started(&config, lane, &key, (authority_epoch, 13))
        .unwrap();
    assert!(
        manual_claim,
        "manual recovery (automatic=false) must bypass elective tier"
    );
    // Properly finish the manual flight so provenance `active_request_sequence` clears,
    // then restore committed timestamps for Tier 2/3 boundary testing.
    assert!(
        store
            .cancel_reconciliation_read(&key, authority_epoch, 13)
            .unwrap()
    );
    store
        .db
        .execute(
            "UPDATE read_state SET in_flight=0, started_at=?1, finished_at=?2,
             last_http_success_at=?2, last_success_at=?2, status=200, failures=0
             WHERE operation_id=?3",
            rusqlite::params![t0 - 2, t0, op.id],
        )
        .unwrap();

    // 4. Tier 2 (+901s) and Tier 3 (+1801s) exact boundaries + uncongested 3600s launch count <= 2.
    ring.record_in_flight_start(op.id, 1, 14, true);
    assert!(ring.record_open_receipt(lane, witness_key.clone(), ts_at(t0), 14));
    assert_eq!(ring.get(op.id).unwrap().repeats, 2);
    let mut pass = ReconciliationPass::default();
    assert!(
        store
            .reconciliation_selection_filtered_in(
                &config,
                lane,
                t0 + 900,
                &mut pass,
                0,
                None,
                Some(&ring),
                None,
            )
            .unwrap()
            .is_empty()
    );
    let mut pass = ReconciliationPass::default();
    assert_eq!(
        store
            .reconciliation_selection_filtered_in(
                &config,
                lane,
                t0 + 901,
                &mut pass,
                0,
                None,
                Some(&ring),
                None,
            )
            .unwrap()
            .len(),
        1
    );

    ring.record_in_flight_start(op.id, 1, 15, true);
    assert!(ring.record_open_receipt(lane, witness_key.clone(), ts_at(t0), 15));
    assert_eq!(ring.get(op.id).unwrap().repeats, 3);
    let mut pass = ReconciliationPass::default();
    assert!(
        store
            .reconciliation_selection_filtered_in(
                &config,
                lane,
                t0 + 1800,
                &mut pass,
                0,
                None,
                Some(&ring),
                None,
            )
            .unwrap()
            .is_empty()
    );
    let mut pass = ReconciliationPass::default();
    assert_eq!(
        store
            .reconciliation_selection_filtered_in(
                &config,
                lane,
                t0 + 1801,
                &mut pass,
                0,
                None,
                Some(&ring),
                None,
            )
            .unwrap()
            .len(),
        1
    );
    // Simulate a 3600s half-open interval at tier 3 (1800s): at most 2 launches in [t0, t0+3600).
    let mut sim_now = t0;
    let mut launches = 0u32;
    let mut sim_seq = 100u64;
    for step in 0..3600 {
        let cur = t0 + step;
        let mut p = ReconciliationPass::default();
        let batch = store
            .reconciliation_selection_filtered_in(
                &config,
                lane,
                cur,
                &mut p,
                0,
                None,
                Some(&ring),
                None,
            )
            .unwrap();
        if !batch.is_empty() {
            launches += 1;
            sim_seq += 1;
            ring.record_in_flight_start(op.id, 1, sim_seq, true);
            store
                .db
                .execute(
                    "UPDATE read_state SET started_at=?1, finished_at=?2,
                     last_http_success_at=?2, last_success_at=?2 WHERE operation_id=?3",
                    rusqlite::params![cur - 2, cur, op.id],
                )
                .unwrap();
            assert!(ring.record_open_receipt(lane, witness_key.clone(), ts_at(cur), sim_seq));
            ring.set_verified_due_at(op.id, Some(cur + 1801));
            sim_now = cur;
        }
    }
    assert!(
        (1..=2).contains(&launches) && sim_now >= t0 + 1801,
        "uncongested 1800s tier over 3600s half-open interval must launch <=2 reads, got {launches}"
    );

    // 5a. Failure-revealing counterexample for Exit #2: keep provenance & witness 100% valid
    // (same config/generation/revision) but close lane admission (`control.paused=1`) -> MUST
    // NOT stay delayed (proves Exit #2 bypassed default-open and computed real admission facts)
    // and MUST immediately promote back to ordinary service (`promoted_ops == [op.id]`)!
    store.db.execute("UPDATE control SET paused=1", []).unwrap();
    let mut pass = ReconciliationPass::default();
    let mut promo_meta = ReconciliationSelectionMeta::default();
    let promoted = store
        .reconciliation_selection_filtered_in(
            &config,
            lane,
            sim_now + 10,
            &mut pass,
            0,
            None,
            Some(&ring),
            Some(&mut promo_meta),
        )
        .unwrap();
    assert_eq!(
        promoted.len(),
        1,
        "closed lane admission with intact provenance must disqualify historical delay AFTER real facts"
    );
    assert_eq!(promo_meta.promoted_ops, vec![op.id]);
    assert!(promo_meta.delayed_historical.is_empty());
    store.db.execute("UPDATE control SET paused=0", []).unwrap();

    // 5b. Provenance loss (config lane_revision mismatch) must ALSO promote and report `promoted_ops`.
    let mut strict_cfg = config.clone();
    strict_cfg
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Bounded(0);
    let mut pass = ReconciliationPass::default();
    let mut promo_meta2 = ReconciliationSelectionMeta::default();
    let promoted2 = store
        .reconciliation_selection_filtered_in(
            &strict_cfg,
            lane,
            sim_now + 10,
            &mut pass,
            0,
            None,
            Some(&ring),
            Some(&mut promo_meta2),
        )
        .unwrap();
    assert_eq!(promoted2.len(), 1);
    assert_eq!(promo_meta2.promoted_ops, vec![op.id]);
    assert!(promo_meta2.delayed_historical.is_empty());

    // 6. Verify lane_summary counts only active witnesses on the matching lane.
    assert_eq!(
        ring.lane_summary(LaneId::Answer, sim_now + 10),
        (1, Some(sim_now + 1801))
    );
    assert_eq!(ring.lane_summary(LaneId::Mine, sim_now + 10), (0, None));
}
