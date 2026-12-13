use super::*;

fn plan(pitches: u32, sharpens: u32, max_calls: u32) -> FrozenPlan {
    FrozenPlan {
        database_id: "0123456789abcdef0123456789abcdef".into(),
        operation_id: 42,
        work_key: "epoch-7".into(),
        pitch_count: pitches,
        max_sharpen_rounds: sharpens,
        max_calls_per_run: max_calls,
        slot_timeout_seconds: 300,
        run_deadline_at: 10_000,
        material_retention_days: 30,
    }
}

fn slot(
    id: i64,
    slot_index: u32,
    stage: Stage,
    execution: SlotExecution,
    outcome: SlotOutcome,
    decision: Option<SlotDecision>,
) -> ObservedSlot {
    ObservedSlot {
        id,
        slot_index,
        stage,
        round: 0,
        parent_slot_id: None,
        incumbent_slot_id: None,
        challenger_slot_id: None,
        launch_at: matches!(execution, SlotExecution::Completed | SlotExecution::Unknown)
            .then_some(1_000),
        execution,
        outcome,
        decision,
        answer_digest: None,
        incumbent_disqualified: false,
        challenger_disqualified: false,
    }
}

#[test]
fn pitch_zero_invalid_then_pitch_one_valid_becomes_incumbent_without_self_select() {
    let p = plan(2, 0, 6);
    let s0 = slot(
        10,
        0,
        Stage::Pitch,
        SlotExecution::Completed,
        SlotOutcome::Invalid,
        Some(SlotDecision::CandidateInvalid),
    );
    assert_eq!(
        next_directive(&p, std::slice::from_ref(&s0), 10, 1_000),
        LoopDirective::RunPitch {
            slot_index: 1,
            pitch_index: 1
        }
    );
    let s1 = slot(
        11,
        1,
        Stage::Pitch,
        SlotExecution::Completed,
        SlotOutcome::Captured,
        Some(SlotDecision::CandidateValid),
    );
    assert_eq!(derive_incumbent(&[s0.clone(), s1.clone()]), Some(11));
    assert_eq!(
        next_directive(&p, &[s0, s1], 10, 1_000),
        LoopDirective::CommitWinner {
            slot_id: 11,
            stop_reason: StopReason::PlanCompleted
        }
    );
}

#[test]
fn select_unknown_keeps_verified_incumbent_and_stops_inference() {
    let p = plan(2, 2, 10);
    let s0 = slot(
        1,
        0,
        Stage::Pitch,
        SlotExecution::Completed,
        SlotOutcome::Captured,
        Some(SlotDecision::CandidateValid),
    );
    let s1 = slot(
        2,
        1,
        Stage::Pitch,
        SlotExecution::Completed,
        SlotOutcome::Captured,
        Some(SlotDecision::CandidateValid),
    );
    let mut s2 = slot(
        3,
        2,
        Stage::Select,
        SlotExecution::Unknown,
        SlotOutcome::Unknown,
        Some(SlotDecision::NoDecision),
    );
    s2.incumbent_slot_id = Some(1);
    s2.challenger_slot_id = Some(2);
    assert_eq!(
        next_directive(&p, &[s0, s1, s2], 10, 1_000),
        LoopDirective::CommitWinner {
            slot_id: 1,
            stop_reason: StopReason::IncumbentKeptAfterSlotUnknown
        }
    );
}

#[test]
fn select_not_started_halts_immediately_before_spending_more_calls() {
    let p = plan(3, 2, 10);
    let s0 = slot(
        1,
        0,
        Stage::Pitch,
        SlotExecution::Completed,
        SlotOutcome::Captured,
        Some(SlotDecision::CandidateValid),
    );
    let s1 = slot(
        2,
        1,
        Stage::Pitch,
        SlotExecution::Completed,
        SlotOutcome::Captured,
        Some(SlotDecision::CandidateValid),
    );
    let mut s2 = slot(
        3,
        2,
        Stage::Select,
        SlotExecution::NotStarted,
        SlotOutcome::NotStarted,
        Some(SlotDecision::KeepIncumbent),
    );
    s2.incumbent_slot_id = Some(1);
    s2.challenger_slot_id = Some(2);
    assert_eq!(
        next_directive(&p, &[s0, s1, s2], 10, 1_000),
        LoopDirective::CommitWinner {
            slot_id: 1,
            stop_reason: StopReason::PrelaunchStoppedSelect
        }
    );
}

#[test]
fn headroom_reservation_requires_two_calls_before_optional_pitch_or_sharpen() {
    let p = plan(2, 1, 10);
    let s0 = slot(
        1,
        0,
        Stage::Pitch,
        SlotExecution::Completed,
        SlotOutcome::Captured,
        Some(SlotDecision::CandidateValid),
    );
    // Only 1 remaining work-key budget left -> cannot afford Pitch + Select.
    assert_eq!(
        next_directive(&p, &[s0], 1, 1_000),
        LoopDirective::CommitWinner {
            slot_id: 1,
            stop_reason: StopReason::BudgetHeadroomExhausted
        }
    );
}

#[test]
fn pairwise_presentation_order_enforces_symmetry_strict_upgrade_and_contradiction_guards() {
    let tie = SelectVerdict {
        choice: SelectChoice::Tie,
        reason_code: SelectReasonCode::TieEquivalent,
        grade_a: 2,
        grade_b: 2,
        preserves_rules_a: true,
        preserves_rules_b: true,
    };
    assert_eq!(
        PresentationOrder::IncumbentFirst.resolve_verdict(tie, true),
        (SlotDecision::KeepIncumbent, "incumbent_kept_tie")
    );
    assert_eq!(
        PresentationOrder::ChallengerFirst.resolve_verdict(tie, true),
        (SlotDecision::KeepIncumbent, "incumbent_kept_tie")
    );

    // Contradictory winner choice with insufficient_evidence never promotes in either order.
    for (order, choice) in [
        (PresentationOrder::IncumbentFirst, SelectChoice::B),
        (PresentationOrder::ChallengerFirst, SelectChoice::A),
    ] {
        let contradictory = SelectVerdict {
            choice,
            reason_code: SelectReasonCode::InsufficientEvidence,
            grade_a: 2,
            grade_b: 2,
            preserves_rules_a: true,
            preserves_rules_b: true,
        };
        assert_eq!(
            order.resolve_verdict(contradictory, false),
            (
                SlotDecision::KeepIncumbent,
                "incumbent_kept_contradictory_reason"
            )
        );
    }

    // Sharpen promotion at passing grades (2 vs 2 and 3 vs 3) promotes on an explicit
    // non-tie blind Select win with rules preserved, while weak grades (0/1) still require
    // a strict grade gain, and ties/regressions keep the incumbent.
    let equal_passing_grade_a_wins = SelectVerdict {
        choice: SelectChoice::A,
        reason_code: SelectReasonCode::StrongerMechanism,
        grade_a: 2,
        grade_b: 2,
        preserves_rules_a: true,
        preserves_rules_b: true,
    };
    assert_eq!(
        PresentationOrder::ChallengerFirst.resolve_verdict(equal_passing_grade_a_wins, false),
        (SlotDecision::PromoteChallenger, "stronger_mechanism")
    );
    assert_eq!(
        PresentationOrder::ChallengerFirst.resolve_verdict(equal_passing_grade_a_wins, true),
        (SlotDecision::PromoteChallenger, "stronger_mechanism")
    );
    let equal_weak_grade_a_wins = SelectVerdict {
        choice: SelectChoice::A,
        reason_code: SelectReasonCode::StrongerMechanism,
        grade_a: 1,
        grade_b: 1,
        preserves_rules_a: true,
        preserves_rules_b: true,
    };
    assert_eq!(
        PresentationOrder::ChallengerFirst.resolve_verdict(equal_weak_grade_a_wins, false),
        (SlotDecision::PromoteChallenger, "stronger_mechanism")
    );
    assert_eq!(
        PresentationOrder::ChallengerFirst.resolve_verdict(equal_weak_grade_a_wins, true),
        (
            SlotDecision::KeepIncumbent,
            "incumbent_kept_no_grade_improvement"
        )
    );
    let equal_zero_grade_a_wins = SelectVerdict {
        grade_a: 0,
        grade_b: 0,
        ..equal_weak_grade_a_wins
    };
    assert_eq!(
        PresentationOrder::ChallengerFirst.resolve_verdict(equal_zero_grade_a_wins, true),
        (
            SlotDecision::KeepIncumbent,
            "incumbent_kept_no_grade_improvement"
        )
    );

    // At the rubric ceiling (3 vs 3), an explicit non-tie blind Select win promotes a
    // Sharpen challenger, while ties and regressions still keep the incumbent.
    let ceiling_win = SelectVerdict {
        choice: SelectChoice::B,
        reason_code: SelectReasonCode::ClearerPrecision,
        grade_a: 3,
        grade_b: 3,
        preserves_rules_a: true,
        preserves_rules_b: true,
    };
    assert_eq!(
        PresentationOrder::IncumbentFirst.resolve_verdict(ceiling_win, true),
        (SlotDecision::PromoteChallenger, "clearer_precision")
    );
    assert_eq!(
        PresentationOrder::ChallengerFirst.resolve_verdict(ceiling_win, true),
        (SlotDecision::KeepIncumbent, "clearer_precision")
    );
    let ceiling_tie = SelectVerdict {
        choice: SelectChoice::Tie,
        reason_code: SelectReasonCode::TieEquivalent,
        grade_a: 3,
        grade_b: 3,
        preserves_rules_a: true,
        preserves_rules_b: true,
    };
    assert_eq!(
        PresentationOrder::IncumbentFirst.resolve_verdict(ceiling_tie, true),
        (SlotDecision::KeepIncumbent, "incumbent_kept_tie")
    );

    // Mirror the canary rule-disqualified verdict under both presentation orders:
    // identical role-relative decision & disqualification regardless of A/B slot order.
    let canary_chal_first = SelectVerdict {
        choice: SelectChoice::A,
        reason_code: SelectReasonCode::BetterConstraintFit,
        grade_a: 3,
        grade_b: 2,
        preserves_rules_a: true,
        preserves_rules_b: false,
    };
    let canary_inc_first = SelectVerdict {
        choice: SelectChoice::B,
        reason_code: SelectReasonCode::BetterConstraintFit,
        grade_a: 2,
        grade_b: 3,
        preserves_rules_a: false,
        preserves_rules_b: true,
    };
    assert_eq!(
        PresentationOrder::ChallengerFirst.resolve_verdict(canary_chal_first, false),
        (SlotDecision::PromoteChallenger, "better_constraint_fit")
    );
    assert_eq!(
        PresentationOrder::IncumbentFirst.resolve_verdict(canary_inc_first, false),
        (SlotDecision::PromoteChallenger, "better_constraint_fit")
    );
    assert_eq!(
        PresentationOrder::ChallengerFirst.rule_disqualifications(true, false),
        (true, false)
    );
    assert_eq!(
        PresentationOrder::IncumbentFirst.rule_disqualifications(false, true),
        (true, false)
    );

    // Blind vocabulary excludes ChallengerRegression, while historical bound verdicts
    // carrying ChallengerRegression still decode and replay cleanly.
    assert!(!SelectReasonCode::BLIND_ALL.contains(&SelectReasonCode::ChallengerRegression));
    assert!(SelectReasonCode::ALL.contains(&SelectReasonCode::ChallengerRegression));
    let historical_verdict = SelectVerdict {
        choice: SelectChoice::A,
        reason_code: SelectReasonCode::ChallengerRegression,
        grade_a: 3,
        grade_b: 1,
        preserves_rules_a: true,
        preserves_rules_b: false,
    };
    let encoded = encode_select_evidence("legacy-inv-1", historical_verdict, "Legacy verdict.");
    let decoded = decode_select_evidence_typed(&encoded).expect("legacy verdict decodes");
    assert_eq!(decoded.invocation_id.as_deref(), Some("legacy-inv-1"));
    assert_eq!(decoded.verdict, historical_verdict);
    assert_eq!(
        PresentationOrder::IncumbentFirst.resolve_verdict(decoded.verdict, false),
        (SlotDecision::KeepIncumbent, "challenger_regression")
    );

    // Rule-losing challenger never promotes even with a higher grade.
    for (order, choice, pa, pb, ga, gb) in [
        (
            PresentationOrder::IncumbentFirst,
            SelectChoice::B,
            true,
            false,
            2,
            3,
        ),
        (
            PresentationOrder::ChallengerFirst,
            SelectChoice::A,
            false,
            true,
            3,
            2,
        ),
    ] {
        let rule_lost = SelectVerdict {
            choice,
            reason_code: SelectReasonCode::StrongerMechanism,
            grade_a: ga,
            grade_b: gb,
            preserves_rules_a: pa,
            preserves_rules_b: pb,
        };
        assert_eq!(
            order.resolve_verdict(rule_lost, true),
            (
                SlotDecision::KeepIncumbent,
                "incumbent_kept_rules_not_preserved"
            )
        );
    }

    // Strictly higher grade + rules preserved promotes challenger in both orders.
    let strict_b = SelectVerdict {
        choice: SelectChoice::B,
        reason_code: SelectReasonCode::ClearerPrecision,
        grade_a: 2,
        grade_b: 3,
        preserves_rules_a: true,
        preserves_rules_b: true,
    };
    assert_eq!(
        PresentationOrder::IncumbentFirst.resolve_verdict(strict_b, true),
        (SlotDecision::PromoteChallenger, "clearer_precision")
    );
    assert_eq!(
        PresentationOrder::ChallengerFirst.resolve_verdict(strict_b, true),
        (SlotDecision::KeepIncumbent, "clearer_precision")
    );

    // High #2: Tie where BOTH candidates violate rules must disqualify the incumbent
    // in both presentation orders and drive next_directive to CloseNoWinner (no dispatchable payload).
    let both_violate = SelectVerdict {
        choice: SelectChoice::Tie,
        reason_code: SelectReasonCode::TieEquivalent,
        grade_a: 2,
        grade_b: 2,
        preserves_rules_a: false,
        preserves_rules_b: false,
    };
    for order in [
        PresentationOrder::IncumbentFirst,
        PresentationOrder::ChallengerFirst,
    ] {
        let (dec, rsn) = order.resolve_verdict(both_violate, false);
        assert_eq!(dec, SlotDecision::NoDecision);
        assert_eq!(rsn, INCUMBENT_DISQUALIFIED_REASON);
        let (inc_disq, chal_disq) = order.rule_disqualifications(
            both_violate.preserves_rules_a,
            both_violate.preserves_rules_b,
        );
        assert!(inc_disq && chal_disq);

        let p0 = slot(
            1,
            0,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::CandidateValid),
        );
        let mut p1 = slot(
            2,
            1,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::CandidateValid),
        );
        p1.round = 1;
        let sel = ObservedSlot {
            id: 3,
            slot_index: 2,
            stage: Stage::Select,
            round: 1,
            parent_slot_id: None,
            incumbent_slot_id: Some(1),
            challenger_slot_id: Some(2),
            launch_at: Some(1_000),
            execution: SlotExecution::Completed,
            outcome: SlotOutcome::Captured,
            decision: Some(dec),
            answer_digest: None,
            incumbent_disqualified: inc_disq,
            challenger_disqualified: chal_disq,
        };
        let history = [p0, p1, sel];
        assert_eq!(derive_incumbent(&history), None);
        assert_eq!(
            next_directive(&plan(2, 1, 6), &history, 6, 1_500),
            LoopDirective::CloseNoWinner {
                stop_reason: StopReason::NoValidCandidate,
            }
        );
    }

    // High #2: Rule eligibility precedes numeric grade — grade-2 compliant challenger
    // replaces grade-3 rule-violating incumbent in BOTH presentation orders!
    for (order, choice, ga, gb, pa, pb) in [
        (
            PresentationOrder::IncumbentFirst,
            SelectChoice::B,
            3,
            2,
            false,
            true,
        ),
        (
            PresentationOrder::ChallengerFirst,
            SelectChoice::A,
            2,
            3,
            true,
            false,
        ),
    ] {
        let verdict = SelectVerdict {
            choice,
            reason_code: SelectReasonCode::BetterConstraintFit,
            grade_a: ga,
            grade_b: gb,
            preserves_rules_a: pa,
            preserves_rules_b: pb,
        };
        assert_eq!(
            order.resolve_verdict(verdict, true),
            (SlotDecision::PromoteChallenger, "better_constraint_fit")
        );
    }

    // Low #2: Legacy plain-text JSON without explicit schema tag is ignored by decode_select_verdict.
    assert!(
        decode_select_verdict(
            r#"{"grade_a":99,"grade_b":0,"preserves_rules_a":true,"preserves_rules_b":false}"#
        )
        .is_none()
    );
    let encoded = encode_select_evidence(
        "inv-unit-select-1",
        SelectVerdict {
            choice: SelectChoice::B,
            reason_code: SelectReasonCode::StrongerMechanism,
            grade_a: 2,
            grade_b: 3,
            preserves_rules_a: true,
            preserves_rules_b: true,
        },
        "Candidate B has stronger causal proof.",
    );
    let decoded_ev = decode_select_evidence_typed(&encoded).unwrap();
    assert_eq!(
        decoded_ev.invocation_id.as_deref(),
        Some("inv-unit-select-1")
    );
    let decoded = decode_select_verdict(&encoded).unwrap();
    assert_eq!(decoded["grade_a"], 2);
    assert_eq!(decoded["grade_b"], 3);
}

#[test]
fn policy_rules_cover_wait_deadlines_select_sharpen_and_derive_incumbent_guards() {
    let p = plan(2, 1, 10);
    // Rule 1: Reserved slot forces Wait.
    let r0 = slot(
        1,
        0,
        Stage::Pitch,
        SlotExecution::Reserved,
        SlotOutcome::Pending,
        None,
    );
    assert_eq!(
        next_directive(&p, std::slice::from_ref(&r0), 10, 1_000),
        LoopDirective::Wait
    );

    // Rule 3: Deadline reached without incumbent -> AbortedDeadline; with incumbent -> CommitWinner.
    assert_eq!(
        next_directive(&p, &[], 10, 10_000),
        LoopDirective::CloseNoWinner {
            stop_reason: StopReason::AbortedDeadline
        }
    );
    let p0 = slot(
        1,
        0,
        Stage::Pitch,
        SlotExecution::Completed,
        SlotOutcome::Captured,
        Some(SlotDecision::CandidateValid),
    );
    assert_eq!(
        next_directive(&p, std::slice::from_ref(&p0), 10, 10_000),
        LoopDirective::CommitWinner {
            slot_id: 1,
            stop_reason: StopReason::DeadlineReachedWithIncumbent
        }
    );

    // Rule 4 + 6 + 7: Pitch 1 valid -> RunSelect -> PromoteChallenger -> RunSharpen -> RunSelect -> CommitWinner.
    let p1 = slot(
        2,
        1,
        Stage::Pitch,
        SlotExecution::Completed,
        SlotOutcome::Captured,
        Some(SlotDecision::CandidateValid),
    );
    let order2 = deterministic_presentation_order(&p.database_id, p.operation_id, 2);
    assert_eq!(
        order2,
        deterministic_presentation_order(&p.database_id, p.operation_id, 2)
    );
    assert_eq!(
        next_directive(&p, &[p0.clone(), p1.clone()], 10, 1_000),
        LoopDirective::RunSelect {
            slot_index: 2,
            round: 0,
            incumbent_slot_id: 1,
            challenger_slot_id: 2,
            presentation_order: order2,
        }
    );
    let mut sel1 = slot(
        3,
        2,
        Stage::Select,
        SlotExecution::Completed,
        SlotOutcome::Captured,
        Some(SlotDecision::PromoteChallenger),
    );
    sel1.incumbent_slot_id = Some(1);
    sel1.challenger_slot_id = Some(2);
    assert_eq!(
        next_directive(&p, &[p0.clone(), p1.clone(), sel1.clone()], 10, 1_000),
        LoopDirective::RunSharpen {
            slot_index: 3,
            round: 1,
            parent_slot_id: 2,
        }
    );

    // derive_incumbent ignores non-Completed/Captured slots even if decision is spoofed.
    let mut bad_sel = sel1.clone();
    bad_sel.execution = SlotExecution::Unknown;
    bad_sel.outcome = SlotOutcome::Unknown;
    assert_eq!(derive_incumbent(&[p0.clone(), p1, bad_sel]), Some(1));

    // Rule 8: All pitches invalid -> NoValidCandidate.
    let inv0 = slot(
        10,
        0,
        Stage::Pitch,
        SlotExecution::Completed,
        SlotOutcome::Invalid,
        Some(SlotDecision::CandidateInvalid),
    );
    let inv1 = slot(
        11,
        1,
        Stage::Pitch,
        SlotExecution::Completed,
        SlotOutcome::Invalid,
        Some(SlotDecision::CandidateInvalid),
    );
    assert_eq!(
        next_directive(&p, &[inv0, inv1], 10, 1_000),
        LoopDirective::CloseNoWinner {
            stop_reason: StopReason::NoValidCandidate
        }
    );

    // Budget zero before first valid candidate -> AbortedBudget.
    assert_eq!(
        next_directive(&p, &[], 0, 1_000),
        LoopDirective::CloseNoWinner {
            stop_reason: StopReason::AbortedBudget
        }
    );
}

#[test]
fn one_sided_rule_violations_permanently_veto_offending_digest_in_both_orders() {
    for order in [
        PresentationOrder::IncumbentFirst,
        PresentationOrder::ChallengerFirst,
    ] {
        let mut p0 = slot(
            1,
            0,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::CandidateValid),
        );
        p0.answer_digest = Some("digest-bad-a".into());
        let mut p1 = slot(
            2,
            1,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::CandidateValid),
        );
        p1.answer_digest = Some("digest-good-b".into());

        // Incumbent (A) violates hard rules, Challenger (B) passes -> Select promotes B.
        let (verdict, expected_inc_disq, expected_chal_disq) = match order {
            PresentationOrder::IncumbentFirst => (
                SelectVerdict {
                    choice: SelectChoice::B,
                    reason_code: SelectReasonCode::BetterConstraintFit,
                    grade_a: 1,
                    grade_b: 3,
                    preserves_rules_a: false,
                    preserves_rules_b: true,
                },
                true,
                false,
            ),
            PresentationOrder::ChallengerFirst => (
                SelectVerdict {
                    choice: SelectChoice::A,
                    reason_code: SelectReasonCode::BetterConstraintFit,
                    grade_a: 3,
                    grade_b: 1,
                    preserves_rules_a: true,
                    preserves_rules_b: false,
                },
                true,
                false,
            ),
        };
        let (dec, _) = order.resolve_verdict(verdict, false);
        assert_eq!(dec, SlotDecision::PromoteChallenger);
        let encoded = encode_select_evidence(
            &format!("inv-veto-{order:?}"),
            verdict,
            "One side broke rules.",
        );
        assert_eq!(
            decode_select_rule_disqualifications(&encoded, order),
            Some((expected_inc_disq, expected_chal_disq))
        );

        let mut sel1 = slot(
            3,
            2,
            Stage::Select,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(dec),
        );
        sel1.incumbent_slot_id = Some(1);
        sel1.challenger_slot_id = Some(2);
        sel1.incumbent_disqualified = expected_inc_disq;
        sel1.challenger_disqualified = expected_chal_disq;

        // Later pitch reproduces bad A verbatim; even if a spoofed Select promoted it,
        // both disqualified_answer_digests() and derive_incumbent() reject it permanently.
        let mut p2_clone = slot(
            4,
            3,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::CandidateValid),
        );
        p2_clone.answer_digest = Some("digest-bad-a".into());
        let mut sel2 = slot(
            5,
            4,
            Stage::Select,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::PromoteChallenger),
        );
        sel2.incumbent_slot_id = Some(2);
        sel2.challenger_slot_id = Some(4);

        let history = [p0, p1, sel1, p2_clone, sel2];
        let vetoed = disqualified_answer_digests(&history);
        assert!(vetoed.contains("digest-bad-a"));
        assert!(!vetoed.contains("digest-good-b"));
        assert_eq!(derive_incumbent(&history), Some(2));
    }
}

#[test]
fn naturalness_lint_catches_triplets_cramming_and_history_overlap() {
    let words = vec!["oasis".into(), "prism".into(), "yarrow".into()];
    let triplet = analyze_answer_naturalness(
        "An oasis forecast opens one. A prism fit opens one. A yarrow label opens one.",
        &words,
        &[],
    );
    assert!(triplet.one_word_sentence_triplet);
    assert!(!triplet.crammed_all_words_single_sentence);
    assert!(triplet.has_flags());

    let crammed = analyze_answer_naturalness(
        "An oasis prism yarrow index logs daily entries. Operators inspect receipts every morning.",
        &words,
        &[],
    );
    assert!(crammed.crammed_all_words_single_sentence);
    assert!(!crammed.one_word_sentence_triplet);

    let clean = analyze_answer_naturalness(
        "Operators publish oasis climate summaries through a prism audit log before release. Downstream analysts verify each yarrow batch against the oasis log.",
        &words,
        &["Unrelated prior response describing queue thresholds and signature rotation.".into()],
    );
    assert!(!clean.has_flags());
    assert_eq!(clean.max_history_trigram_overlap_pct, 0);

    let clean_three_sentences = analyze_answer_naturalness(
        "Admission to a fable illustration market requires a daily ID-bound hash with fifty leading zero bits. An unpredictable beacon pulse seeds each day's puzzles cleanly. The publisher verifies one hash and rejects any ledge sketch bid without valid proof.",
        &["pulse".into(), "ledge".into(), "fable".into()],
        &[],
    );
    assert!(
        !clean_three_sentences.one_word_sentence_triplet,
        "normal substantive three-sentence prose must not trigger choppy triplet lint"
    );

    let decimal = analyze_answer_naturalness(
        "Voltage and current determine power at 2.5 volts.",
        &["voltage".into(), "current".into(), "power".into()],
        &[],
    );
    assert!(!decimal.crammed_all_words_single_sentence);
    assert!(!decimal.has_flags());

    let recycled = analyze_answer_naturalness(
            "Operators publish oasis climate summaries through a prism audit log before release. Downstream analysts verify each yarrow batch.",
            &words,
            &["Operators publish oasis climate summaries through a prism audit log before release every Tuesday.".into()],
        );
    assert!(recycled.high_history_overlap);
    assert!(recycled.max_history_trigram_overlap_pct >= 25);
}

#[test]
fn select_critique_resolves_ab_mapping_sanitizes_and_bounds() {
    let verdict = SelectVerdict {
        choice: SelectChoice::B,
        reason_code: SelectReasonCode::ClearerPrecision,
        grade_a: 2,
        grade_b: 3,
        preserves_rules_a: true,
        preserves_rules_b: true,
    };
    let encoded = encode_select_evidence(
        "inv-crit-1",
        verdict,
        "Candidate B explains\tthe mechanism\x07 clearly,\nwhile Candidate A hedges.",
    );
    // ChallengerFirst + target_is_incumbent=true => target was Candidate B (preferred=this_draft, grade 3 vs 2).
    let snap_b =
        decode_select_critique_for_slot(&encoded, PresentationOrder::ChallengerFirst, true)
            .unwrap();
    assert!(!snap_b.incumbent_was_a);
    assert_eq!(snap_b.preferred, "this_draft");
    assert_eq!((snap_b.own_grade, snap_b.other_grade), (3, 2));
    assert!(!snap_b.rationale.contains('\x07'));

    // ChallengerFirst + target_is_incumbent=false => target was Candidate A (preferred=opponent, grade 2 vs 3).
    let snap_a =
        decode_select_critique_for_slot(&encoded, PresentationOrder::ChallengerFirst, false)
            .unwrap();
    assert!(snap_a.incumbent_was_a);
    assert_eq!(snap_a.preferred, "opponent");
    assert_eq!((snap_a.own_grade, snap_a.other_grade), (2, 3));

    // Equal-grade 2/2 where choice flips A vs B must produce distinct preferred labels.
    let eq_a = SelectCritiqueSnapshot::from_verdict(
        SelectVerdict {
            choice: SelectChoice::A,
            reason_code: SelectReasonCode::ClearerPrecision,
            grade_a: 2,
            grade_b: 2,
            preserves_rules_a: true,
            preserves_rules_b: true,
        },
        "Preferred draft is sharper.",
        PresentationOrder::IncumbentFirst,
        true,
    );
    let eq_b = SelectCritiqueSnapshot::from_verdict(
        SelectVerdict {
            choice: SelectChoice::B,
            reason_code: SelectReasonCode::ClearerPrecision,
            grade_a: 2,
            grade_b: 2,
            preserves_rules_a: true,
            preserves_rules_b: true,
        },
        "Preferred draft is sharper.",
        PresentationOrder::IncumbentFirst,
        true,
    );
    assert_ne!(
        format_sharpen_critique(Some(&eq_a), &AnswerNaturalnessReport::default()),
        format_sharpen_critique(Some(&eq_b), &AnswerNaturalnessReport::default())
    );

    let (short_formatted, short_truncated) =
        format_sharpen_critique_checked(Some(&eq_a), &AnswerNaturalnessReport::default());
    assert!(!short_formatted.is_empty());
    assert!(!short_truncated);

    let long_snap = SelectCritiqueSnapshot {
        rationale: "改".repeat(1200),
        ..snap_b
    };
    let lint = AnswerNaturalnessReport {
        one_word_sentence_triplet: true,
        ..Default::default()
    };
    let (formatted, truncated) = format_sharpen_critique_checked(Some(&long_snap), &lint);
    assert!(truncated);
    assert_eq!(formatted, format_sharpen_critique(Some(&long_snap), &lint));
    assert!(formatted.len() <= MAX_SHARPEN_CRITIQUE_FORMAT_BYTES);
    assert!(formatted.contains("Naturalness lint notes:"));
    assert!(formatted.contains("Candidate B"));
    assert!(formatted.ends_with("..."));
}

#[test]
fn exhaustive_resolve_verdict_symmetry_rule_precedence_and_strict_upgrade_proof() {
    let orders = [
        PresentationOrder::IncumbentFirst,
        PresentationOrder::ChallengerFirst,
    ];
    let choices = [SelectChoice::A, SelectChoice::B, SelectChoice::Tie];
    let reasons = [
        SelectReasonCode::StrongerMechanism,
        SelectReasonCode::TieEquivalent,
    ];
    let mut checked = 0usize;
    for order in orders {
        for preserves_a in [false, true] {
            for preserves_b in [false, true] {
                for grade_a in 0u8..=3 {
                    for grade_b in 0u8..=3 {
                        for choice in choices {
                            for reason_code in reasons {
                                for strict_upgrade in [false, true] {
                                    checked += 1;
                                    let verdict = SelectVerdict {
                                        choice,
                                        reason_code,
                                        grade_a,
                                        grade_b,
                                        preserves_rules_a: preserves_a,
                                        preserves_rules_b: preserves_b,
                                    };
                                    let (dec, rsn) = order.resolve_verdict(verdict, strict_upgrade);

                                    // 1. Exact A/B permutation symmetry: swapping A<->B and flipping order
                                    //    must produce the exact same decision and reason.
                                    let swapped_order = match order {
                                        PresentationOrder::IncumbentFirst => {
                                            PresentationOrder::ChallengerFirst
                                        }
                                        PresentationOrder::ChallengerFirst => {
                                            PresentationOrder::IncumbentFirst
                                        }
                                    };
                                    let swapped_choice = match choice {
                                        SelectChoice::A => SelectChoice::B,
                                        SelectChoice::B => SelectChoice::A,
                                        SelectChoice::Tie => SelectChoice::Tie,
                                    };
                                    let swapped_verdict = SelectVerdict {
                                        choice: swapped_choice,
                                        reason_code,
                                        grade_a: grade_b,
                                        grade_b: grade_a,
                                        preserves_rules_a: preserves_b,
                                        preserves_rules_b: preserves_a,
                                    };
                                    assert_eq!(
                                        (dec, rsn),
                                        swapped_order
                                            .resolve_verdict(swapped_verdict, strict_upgrade),
                                        "permutation symmetry violated"
                                    );

                                    // 2. Rule preservation precedence: rule-violating candidate NEVER wins or stays incumbent.
                                    let (inc_ok, ch_ok, inc_g, ch_g) = match order {
                                        PresentationOrder::IncumbentFirst => {
                                            (preserves_a, preserves_b, grade_a, grade_b)
                                        }
                                        PresentationOrder::ChallengerFirst => {
                                            (preserves_b, preserves_a, grade_b, grade_a)
                                        }
                                    };
                                    if !ch_ok {
                                        assert_ne!(
                                            dec,
                                            SlotDecision::PromoteChallenger,
                                            "rule-violating challenger must never promote"
                                        );
                                    }
                                    if !inc_ok {
                                        assert_ne!(
                                            dec,
                                            SlotDecision::KeepIncumbent,
                                            "rule-violating incumbent must never be kept"
                                        );
                                    }

                                    // 3. Strict upgrade invariant (Sharpen): when both preserve rules and
                                    //    strict_upgrade is required, challenger promotes only on ch_g > inc_g
                                    //    or at passing equal grades (inc_g >= 2 && ch_g == inc_g).
                                    if strict_upgrade
                                        && inc_ok
                                        && ch_ok
                                        && dec == SlotDecision::PromoteChallenger
                                    {
                                        assert!(
                                            ch_g > inc_g || (inc_g >= 2 && ch_g == inc_g),
                                            "strict upgrade violated: inc={inc_g} ch={ch_g}"
                                        );
                                    }
                                    if strict_upgrade
                                        && inc_ok
                                        && ch_ok
                                        && inc_g < 2
                                        && ch_g <= inc_g
                                    {
                                        assert_ne!(
                                            dec,
                                            SlotDecision::PromoteChallenger,
                                            "weak equal/lower sharpen must never promote: inc={inc_g} ch={ch_g}"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(checked, 1536);
}

#[test]
fn shared_answerloop_helpers_enforce_strict_upgrade_rejection_precedence_and_budget_clamping() {
    let mut s_pitch = slot(
        1,
        0,
        Stage::Pitch,
        SlotExecution::Completed,
        SlotOutcome::Captured,
        Some(SlotDecision::CandidateValid),
    );
    s_pitch.answer_digest = Some("digest-a".into());
    let mut s_sharpen = slot(
        2,
        1,
        Stage::Sharpen,
        SlotExecution::Completed,
        SlotOutcome::Captured,
        Some(SlotDecision::CandidateValid),
    );
    s_sharpen.answer_digest = Some("digest-b".into());
    let mut s_sel_veto = slot(
        3,
        2,
        Stage::Select,
        SlotExecution::Completed,
        SlotOutcome::Captured,
        Some(SlotDecision::KeepIncumbent),
    );
    s_sel_veto.incumbent_slot_id = Some(1);
    s_sel_veto.challenger_slot_id = Some(2);
    s_sel_veto.challenger_disqualified = true;

    let slots = vec![s_pitch, s_sharpen, s_sel_veto];
    assert!(!challenger_requires_strict_upgrade(&slots, 1));
    assert!(challenger_requires_strict_upgrade(&slots, 2));
    assert!(!challenger_requires_strict_upgrade(&slots, 999));

    // Disqualified digest takes precedence even if it also matched incumbent.
    assert_eq!(
        candidate_rejection_reason(Stage::Pitch, "digest-b", Some("digest-b"), &slots),
        Some("draft_matches_disqualified_answer")
    );
    assert_eq!(
        candidate_rejection_reason(Stage::Pitch, "digest-a", Some("digest-a"), &slots),
        Some("pitch_identical_to_incumbent")
    );
    assert_eq!(
        candidate_rejection_reason(Stage::Sharpen, "digest-a", Some("digest-a"), &slots),
        Some("sharpen_identical_to_incumbent")
    );
    assert_eq!(
        candidate_rejection_reason(Stage::Sharpen, "digest-c", Some("digest-a"), &slots),
        None
    );

    assert_eq!(clamped_slot_budget(120, 0, None), None);
    assert_eq!(clamped_slot_budget(120, -5, None), None);
    assert_eq!(
        clamped_slot_budget(120, 60, Some(std::time::Duration::ZERO)),
        None
    );
    assert_eq!(
        clamped_slot_budget(120, 45, Some(std::time::Duration::from_secs(30))),
        Some(std::time::Duration::from_secs(30))
    );
    assert_eq!(
        clamped_slot_budget(120, 45, Some(std::time::Duration::from_secs(90))),
        Some(std::time::Duration::from_secs(45))
    );
    assert_eq!(
        clamped_slot_budget(20, 45, None),
        Some(std::time::Duration::from_secs(20))
    );
}
