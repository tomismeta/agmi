use super::*;

fn fixture() -> (Connection, Config) {
    let db = Connection::open_in_memory().unwrap();
    schema::initialize_schema(&db).unwrap();
    db.execute(
        "INSERT INTO control(singleton,paused,generation,identity,version) VALUES(1,0,1,'{}',4)",
        [],
    )
    .unwrap();
    for lane in LaneId::ALL {
        db.execute("INSERT INTO lane_control(lane,paused,control_revision,gate_device,gate_inode) VALUES(?1,0,0,0,0)",
                [lane.as_str()]).unwrap();
    }
    let mut config = Config::default();
    config.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .answer
        .participation
        .max_historical_unknown_answers = 1;
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Bounded(100);
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 10;
    config
        .capabilities
        .answer
        .participation
        .uncertain_answer_retry_seconds = 20;
    (db, config)
}

fn operation(db: &Connection, id: i64, lane: LaneId, state: &str, epoch: u64) {
    db.execute("INSERT INTO operations(id,kind,work_key,state,request,generation,revision,created_at,updated_at)
            VALUES(?1,?2,?3,?4,?5,1,'revision',100,100)",
            params![id,lane.as_str(),format!("{epoch}:{id}"),state,json!({"solver":{"epoch":epoch}}).to_string()]).unwrap();
    db.execute("INSERT INTO operation_evidence(operation_id,dispatch_sequence,blocked_since) VALUES(?1,?1,100)",[id]).unwrap();
}

fn witness(db: &Connection, original: i64, accepted: i64) {
    operation(db, accepted, LaneId::Answer, "final", 7);
    db.execute(
        "UPDATE operations SET txid='accepted' WHERE id=?1",
        [accepted],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operation_links VALUES(?1,?2,1)",
        params![accepted, original],
    )
    .unwrap();
}

fn view(a: &UncertaintyAccounting) -> Value {
    json!({"total":a.total,"history_evaluated":a.history_evaluated,"own_total":a.own_total,
            "own_exempt":a.own_exempt,
            "own_blockers":a.own_blockers,"eligible":a.eligible,"exempt":a.exempt,
            "historical":a.historical,"blockers":a.blockers,"writing":a.writing,
            "retry_not_before":a.retry_not_before,"grace_until":a.grace_until,
            "retry_grace_until":a.retry_grace_until,"restriction_scope":a.restriction_scope,
            "retry_origin_floor":a.retry_origin_floor,"legacy_floor":a.restriction_basis == Some("retained_legacy_floor")})
}

#[test]
fn snapshot_matches_streaming_for_exact_exclusions_and_retry_origins() {
    let (db, mut config) = fixture();
    for id in 1..=25 {
        operation(&db, id, LaneId::Answer, "unknown", 7);
    }
    operation(&db, 30, LaneId::Judge, "dispatching", 8);
    witness(&db, 1, 101);
    witness(&db, 2, 102);
    db.execute(
        "INSERT INTO operation_timing(operation_id,retry_not_before) VALUES(2,131)",
        [],
    )
    .unwrap();
    // Exercise capped and linked modes without using a sampled exemption as a count.
    for linked in [false, true] {
        if linked {
            config
                .capabilities
                .answer
                .participation
                .historical_unknown_answer_capacity = HistoricalAnswerCapacity::AcceptedLinked;
        }
        let snapshot = AccountingReadSnapshot::load(&db, &config).unwrap();
        for lane in LaneId::ALL {
            for excluded in [None, Some(1), Some(2), Some(30), Some(999)] {
                for retry in [None, Some(2), Some(30)] {
                    let streamed =
                        uncertainty_accounting(&db, &config, lane, excluded, retry, true).unwrap();
                    let read = snapshot
                        .accounting(&db, &config, lane, excluded, retry)
                        .unwrap();
                    assert_eq!(view(&streamed), view(&read));
                }
            }
        }
        let a = snapshot
            .accounting(&db, &config, LaneId::Answer, None, None)
            .unwrap();
        assert_eq!(a.total, 26);
        assert_eq!(a.blockers.len(), HISTORICAL_EXAMPLE_LIMIT);
        assert!(a.writing);
        let excluded = snapshot
            .accounting(&db, &config, LaneId::Answer, Some(1), None)
            .unwrap();
        assert_eq!(excluded.historical[0].operation_id, 2);
        assert!(!snapshot.capacity_counted_row(&config, LaneId::Answer, 1, "unknown", true));
        assert_eq!(
            snapshot.capacity_counted_row(&config, LaneId::Answer, 2, "unknown", true),
            !linked
        );
        assert!(snapshot.retained_id_count() <= LaneId::COUNT * 3 * HISTORICAL_EXAMPLE_LIMIT);
    }
}

#[test]
fn linked_witness_is_revoked_and_never_inferred_from_epoch_or_age() {
    let (db, config) = fixture();
    operation(&db, 1, LaneId::Answer, "unknown", 7);
    witness(&db, 1, 101);
    witness(&db, 1, 102);
    let read = || uncertainty_accounting(&db, &config, LaneId::Answer, None, None, true).unwrap();
    assert_eq!(read().historical[0].accepted_answer_id, 101);
    db.execute(
        "UPDATE operations SET txid=NULL,state='unknown' WHERE id=101",
        [],
    )
    .unwrap();
    assert_eq!(read().historical[0].accepted_answer_id, 102);
    db.execute(
        "UPDATE operations SET request='{\"solver\":{\"epoch\":8}}' WHERE id=102",
        [],
    )
    .unwrap();
    assert_eq!(read().exempt, 0);
    db.execute(
        "UPDATE operations SET request='{\"solver\":{\"epoch\":7}}' WHERE id=102",
        [],
    )
    .unwrap();
    db.execute(
        "UPDATE operations SET job_id='still-pollable' WHERE id=1",
        [],
    )
    .unwrap();
    assert_eq!(read().exempt, 0);
    db.execute("UPDATE operations SET job_id=NULL WHERE id=1", [])
        .unwrap();
    db.execute(
        "UPDATE operation_evidence SET dispatch_sequence=NULL WHERE operation_id=1",
        [],
    )
    .unwrap();
    assert_eq!(read().exempt, 0);
}

#[test]
fn retry_and_server_floors_remain_strict_at_cutoff_boundaries() {
    let (db, mut config) = fixture();
    operation(&db, 1, LaneId::Answer, "unknown", 7);
    db.execute(
        "INSERT INTO operation_timing(operation_id,retry_not_before) VALUES(1,121)",
        [],
    )
    .unwrap();
    let authority = format!("{}\n{}", config.network.chain, config.network.address);
    let origin = reqwest::Url::parse(&config.network.base_url)
        .unwrap()
        .origin()
        .ascii_serialization();
    db.execute("INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
            VALUES(?1,?2,'answer_judge_effects','','server',130,100,'r','server',0,1)",params![authority,origin]).unwrap();
    let a = uncertainty_accounting(&db, &config, LaneId::Answer, None, Some(1), false).unwrap();
    let policy = config.participation(LaneId::Answer);
    assert_eq!(
        Store::account_blocker_at(
            policy,
            &a,
            true,
            AdmissionCutoff {
                at: 120,
                grant_id: 0
            }
        )
        .unwrap()
        .0,
        "operation_retry_minimum"
    );
    assert_eq!(
        Store::account_blocker_at(
            policy,
            &a,
            true,
            AdmissionCutoff {
                at: 129,
                grant_id: 0
            }
        )
        .unwrap()
        .0,
        "shared_server_restriction"
    );
    assert!(
        Store::account_blocker_at(
            policy,
            &a,
            true,
            AdmissionCutoff {
                at: 130,
                grant_id: 0
            }
        )
        .is_none()
    );
    let mine = uncertainty_accounting(&db, &config, LaneId::Mine, None, None, false).unwrap();
    assert_eq!(mine.retry_not_before, 0);
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = u64::MAX;
    assert_eq!(
        uncertainty_accounting(&db, &config, LaneId::Answer, None, None, false)
            .unwrap()
            .grace_until,
        i64::MAX
    );
}

#[test]
fn manual_grant_requires_current_lane_revision_and_no_revocation() {
    let (db, mut config) = fixture();
    config.capabilities.answer.participation.mode = ParticipationMode::Manual;
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 0;
    operation(&db, 1, LaneId::Judge, "unknown", 7);
    operation(&db, 2, LaneId::Answer, "prepared", 9);
    db.execute(
        "UPDATE operation_evidence SET dispatch_sequence=NULL WHERE operation_id=2",
        [],
    )
    .unwrap();
    let op = Operation {
        id: 2,
        kind: LaneId::Answer,
        key: "9:2".into(),
        state: "prepared".into(),
        request: json!({"solver":{"epoch":9}}),
        strict_epoch: Some(9),
        result: None,
        payload: None,
        job_id: None,
        txid: None,
        next_at: 0,
        binding_revision: 0,
        persisted_binding_revision: std::cell::Cell::new(0),
        persisted_state: std::cell::RefCell::new("prepared".into()),
        generation: 1,
    };
    db.execute("INSERT INTO manual_grants(id,epoch,kind,generation,created_at,lane_control_revision) VALUES(1,9,'answer',1,100,NULL)",[]).unwrap();
    let cutoff = AdmissionCutoff {
        at: 200,
        grant_id: 1,
    };
    assert!(
        risk_decision_at(&db, &config, &op, cutoff)
            .unwrap()
            .is_none()
    );
    db.execute(
        "UPDATE manual_grants SET lane_control_revision=0 WHERE id=1",
        [],
    )
    .unwrap();
    assert!(
        risk_decision_at(&db, &config, &op, cutoff)
            .unwrap()
            .is_some()
    );
    assert!(
        risk_decision_at(
            &db,
            &config,
            &op,
            AdmissionCutoff {
                at: 200,
                grant_id: 0
            }
        )
        .unwrap()
        .is_none()
    );
    assert!(
        risk_decision_at(
            &db,
            &config,
            &op,
            AdmissionCutoff {
                at: 99,
                grant_id: 1
            }
        )
        .unwrap()
        .is_none()
    );
    db.execute("UPDATE manual_grants SET consumed_by=2 WHERE id=1", [])
        .unwrap();
    assert!(
        risk_decision_at(&db, &config, &op, cutoff)
            .unwrap()
            .is_none()
    );
    db.execute("UPDATE manual_grants SET consumed_by=NULL WHERE id=1", [])
        .unwrap();
    db.execute(
        "UPDATE lane_control SET control_revision=1 WHERE lane='judge'",
        [],
    )
    .unwrap();
    assert!(
        risk_decision_at(&db, &config, &op, cutoff)
            .unwrap()
            .is_some()
    );
    db.execute(
        "UPDATE lane_control SET control_revision=1 WHERE lane='answer'",
        [],
    )
    .unwrap();
    assert!(
        risk_decision_at(&db, &config, &op, cutoff)
            .unwrap()
            .is_none()
    );
    db.execute(
        "UPDATE manual_grants SET lane_control_revision=1 WHERE id=1",
        [],
    )
    .unwrap();
    db.execute("INSERT INTO manual_grant_revocations VALUES(1,150)", [])
        .unwrap();
    assert!(
        risk_decision_at(&db, &config, &op, cutoff)
            .unwrap()
            .is_none()
    );
}

#[test]
fn dispatch_residue_survives_recovery_and_confirmation_releases_capacity() {
    let (db, config) = fixture();
    operation(&db, 1, LaneId::Judge, "dispatching", 7);
    let initial = uncertainty_accounting(&db, &config, LaneId::Judge, None, None, false).unwrap();
    assert_eq!(initial.total, 1);
    assert!(initial.writing);
    db.execute("UPDATE operations SET state='unknown' WHERE id=1", [])
        .unwrap();
    let recovered = uncertainty_accounting(&db, &config, LaneId::Judge, None, None, false).unwrap();
    assert_eq!(recovered.total, 1);
    assert!(!recovered.writing);
    assert_eq!(initial.grace_until, recovered.grace_until);
    db.execute(
        "UPDATE operations SET state='included_pending',txid='tx' WHERE id=1",
        [],
    )
    .unwrap();
    assert_eq!(
        uncertainty_accounting(&db, &config, LaneId::Judge, None, None, false)
            .unwrap()
            .active(),
        1
    );
    db.execute("UPDATE operations SET state='confirmed' WHERE id=1", [])
        .unwrap();
    assert_eq!(
        uncertainty_accounting(&db, &config, LaneId::Judge, None, None, false)
            .unwrap()
            .total,
        0
    );
}

#[test]
fn accounting_floor_respects_max_of_bare_and_exact_trailing_slash_only() {
    let (db, config) = fixture();
    let authority = format!("{}\n{}", config.network.chain, config.network.address);
    let bare = canonical_origin_for_config(&config).unwrap();
    let (_, slash) = origin_lookup_keys(&bare);

    db.execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES(?1,?2,'legacy_account_effect','*','retained_legacy_floor',500,0,'legacy','legacy',0,1)",
            params![authority, slash],
        )
        .unwrap();
    db.execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES(?1,?2,'account_authenticated','*','server_retry_after',400,100,'r1','answer',1,1)",
            params![authority, bare],
        )
        .unwrap();
    db.execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES(?1,?2,'account_authenticated','*','server_retry_after',900,100,'r2','answer',1,1)",
            params![authority, format!("{bare}//")],
        )
        .unwrap();
    db.execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES(?1,?2,'account_authenticated','*','server_retry_after',950,100,'r3','answer',1,1)",
            params![authority, format!("{bare}/api")],
        )
        .unwrap();
    db.execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES(?1,?2,'account_authenticated','*','server_retry_after',990,100,'r4','answer',1,1)",
            params![format!("other-chain\n{}", config.network.address), slash],
        )
        .unwrap();

    let answer = uncertainty_accounting(&db, &config, LaneId::Answer, None, None, false).unwrap();
    assert_eq!(answer.retry_not_before, 500);
    assert_eq!(answer.restriction_basis, Some("retained_legacy_floor"));
    assert_eq!(
        answer.restriction_scope.as_deref(),
        Some("legacy_account_effect")
    );

    db.execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES(?1,?2,'answer_judge_effects','*','server_retry_after',650,200,'r5','answer',0,1)",
            params![authority, bare],
        )
        .unwrap();
    let answer_after =
        uncertainty_accounting(&db, &config, LaneId::Answer, None, None, false).unwrap();
    assert_eq!(answer_after.retry_not_before, 650);
    assert_eq!(answer_after.restriction_basis, Some("server_retry_after"));
    assert_eq!(
        answer_after.restriction_scope.as_deref(),
        Some("answer_judge_effects")
    );

    let mine = uncertainty_accounting(&db, &config, LaneId::Mine, None, None, false).unwrap();
    assert_eq!(mine.retry_not_before, 500);
    assert_eq!(mine.restriction_basis, Some("retained_legacy_floor"));
}
