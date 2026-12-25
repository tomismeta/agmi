use crate::decision::profile_switch::{
    Phase, SelectedProfile, SwitchAction, SwitchEvidence, SwitchState, downgrade_allowed,
    may_restore_source_pause, may_resume_target, next_action, startup_allowed,
};
use crate::{Rng, VectorSink, encode_u8};
use serde_json::{Value, json};

const PHASES: [Phase; 7] = [
    Phase::None,
    Phase::Prepared,
    Phase::Draining,
    Phase::Quiesced,
    Phase::Selected,
    Phase::Restoring,
    Phase::Complete,
];

const SELECTED: [SelectedProfile; 4] = [
    SelectedProfile::Source,
    SelectedProfile::Target,
    SelectedProfile::Foreign,
    SelectedProfile::Corrupt,
];

#[derive(Default)]
pub(crate) struct Coverage {
    next: [usize; 8],
    startup: [usize; 2],
    restore: [usize; 2],
    resume: [usize; 2],
    downgrade: [usize; 2],
}

impl Coverage {
    fn branches(&self) -> [&[usize]; 5] {
        [
            &self.next,
            &self.startup,
            &self.restore,
            &self.resume,
            &self.downgrade,
        ]
    }

    pub(crate) fn assert_complete(&self) {
        for counts in self.branches() {
            assert!(
                !counts.contains(&0),
                "missing profile_switch branch: {counts:?}"
            );
        }
    }

    pub(crate) fn total(&self) -> usize {
        self.branches().into_iter().flatten().sum()
    }
}

fn encode_state(s: SwitchState) -> Value {
    json!([
        encode_u8(s.phase as u8),
        encode_u8(s.selected as u8),
        s.cancelled,
        s.target_originally_paused,
        s.explicit_resume,
        s.update_pending,
    ])
}

fn encode_evidence(e: &SwitchEvidence) -> Value {
    json!([
        e.lease_held,
        e.source_authority_matches,
        e.target_authority_matches,
        e.target_valid,
        e.drain_verified,
        e.stopped_verified,
        e.source_pause_matches,
        e.target_intent_matches,
        e.target_running_verified,
        e.target_profile_aware,
    ])
}

pub(crate) fn push_vectors(sink: &mut VectorSink, rng: &mut Rng, cov: &mut Coverage) {
    let mut seq = 0usize;
    let mut push = |op: &str, args: Value, expected: Value| {
        let id = format!("{op}.{seq}");
        seq += 1;
        let req = serde_json::to_string(&(1, &id, op, args)).unwrap();
        sink.push(id, req, expected);
    };

    let all_good = SwitchEvidence {
        lease_held: true,
        source_authority_matches: true,
        target_authority_matches: true,
        target_valid: true,
        drain_verified: true,
        stopped_verified: true,
        source_pause_matches: true,
        target_intent_matches: true,
        target_running_verified: true,
        target_profile_aware: true,
    };

    // Exhaustive over phases x selected x cancelled x explicit_resume with good evidence,
    // plus randomized evidence fuzzing.
    for phase in PHASES {
        for selected in SELECTED {
            for cancelled in [false, true] {
                for explicit_resume in [false, true] {
                    let s = SwitchState {
                        phase,
                        selected,
                        cancelled,
                        target_originally_paused: !explicit_resume,
                        explicit_resume,
                        update_pending: false,
                    };
                    let act = next_action(s, &all_good);
                    cov.next[act as usize] += 1;
                    push(
                        "PS.next",
                        json!([encode_state(s), encode_evidence(&all_good)]),
                        encode_u8(act as u8),
                    );
                    let res = may_resume_target(s, &all_good);
                    cov.resume[usize::from(res)] += 1;
                    push(
                        "PS.resume_target",
                        json!([encode_state(s), encode_evidence(&all_good)]),
                        json!(res),
                    );
                    for owned in [false, true] {
                        let rst = may_restore_source_pause(s, &all_good, owned);
                        cov.restore[usize::from(rst)] += 1;
                        push(
                            "PS.restore_source",
                            json!([encode_state(s), encode_evidence(&all_good), owned]),
                            json!(rst),
                        );
                    }
                }
            }
        }
    }

    for _ in 0..96 {
        let s = SwitchState {
            phase: PHASES[(rng.next_u64() as usize) % PHASES.len()],
            selected: SELECTED[(rng.next_u64() as usize) % SELECTED.len()],
            cancelled: rng.next_bool(),
            target_originally_paused: rng.next_bool(),
            explicit_resume: rng.next_bool(),
            update_pending: rng.next_bool(),
        };
        let e = SwitchEvidence {
            lease_held: rng.next_bool(),
            source_authority_matches: rng.next_bool(),
            target_authority_matches: rng.next_bool(),
            target_valid: rng.next_bool(),
            drain_verified: rng.next_bool(),
            stopped_verified: rng.next_bool(),
            source_pause_matches: rng.next_bool(),
            target_intent_matches: rng.next_bool(),
            target_running_verified: rng.next_bool(),
            target_profile_aware: rng.next_bool(),
        };
        let act: SwitchAction = next_action(s, &e);
        cov.next[act as usize] += 1;
        push(
            "PS.next",
            json!([encode_state(s), encode_evidence(&e)]),
            encode_u8(act as u8),
        );
        let owned = rng.next_bool();
        let rst = may_restore_source_pause(s, &e, owned);
        cov.restore[usize::from(rst)] += 1;
        push(
            "PS.restore_source",
            json!([encode_state(s), encode_evidence(&e), owned]),
            json!(rst),
        );
        let res = may_resume_target(s, &e);
        cov.resume[usize::from(res)] += 1;
        push(
            "PS.resume_target",
            json!([encode_state(s), encode_evidence(&e)]),
            json!(res),
        );
    }

    for sm in [false, true] {
        for rv in [false, true] {
            for phase in PHASES {
                for up in [false, true] {
                    for am in [false, true] {
                        let ok = startup_allowed(sm, rv, phase, up, am);
                        cov.startup[usize::from(ok)] += 1;
                        push(
                            "PS.startup",
                            json!([sm, rv, encode_u8(phase as u8), up, am]),
                            json!(ok),
                        );
                    }
                }
            }
        }
    }

    for na in [false, true] {
        for ta in [false, true] {
            for sp in [false, true] {
                let ok = downgrade_allowed(na, ta, sp);
                cov.downgrade[usize::from(ok)] += 1;
                push("PS.downgrade", json!([na, ta, sp]), json!(ok));
            }
        }
    }
}
