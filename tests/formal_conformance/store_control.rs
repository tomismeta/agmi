use crate::decision::lifecycle::Shift;
use crate::decision::store_control::{
    LaneCasInput, LaneCasOutcome, LaneGate, LaneShiftInput, SealAdmissibility, SealObservation,
    SealRecord, classify_anchor_shift, classify_lane_shift, classify_seal_admissibility,
    combine_source_shifts, decide_lane_cas,
};
use crate::journal::CURRENT_JOURNAL_FORMAT;
use crate::{VectorSink, encode_i64, encode_opt_i64, encode_u8};
use serde_json::{Value, json};

const SHIFTS: [Shift; 4] = [
    Shift::Exact,
    Shift::Uniform,
    Shift::PartialRefresh,
    Shift::Unsupported,
];
const FORMATS: [i64; 10] = [
    i64::MIN,
    -1,
    0,
    1,
    2,
    3,
    4,
    CURRENT_JOURNAL_FORMAT,
    CURRENT_JOURNAL_FORMAT + 1,
    i64::MAX,
];

#[derive(Default)]
pub(crate) struct Coverage {
    anchor: [usize; 3],
    lane: [usize; 5],
    combine: [usize; 8],
    cas: [usize; 7],
    seal: [usize; 8],
}

impl Coverage {
    fn branches(&self) -> [&[usize]; 5] {
        [
            &self.anchor,
            &self.lane,
            &self.combine,
            &self.cas,
            &self.seal,
        ]
    }

    pub(crate) fn assert_complete(&self) {
        for counts in self.branches() {
            assert!(
                !counts.contains(&0),
                "missing store control branch: {counts:?}"
            );
        }
    }

    pub(crate) fn total(&self) -> usize {
        self.branches().into_iter().flatten().sum()
    }
}

fn encode_shift(shift: Shift) -> Value {
    json!([shift as u8])
}

fn encode_gate(gate: LaneGate) -> Value {
    json!([
        encode_i64(gate.device),
        encode_i64(gate.live_device),
        gate.inode_matches
    ])
}

pub(crate) fn push_vectors(sink: &mut VectorSink, cov: &mut Coverage) {
    let mut seq = 0usize;
    let mut push = |op: &str, args: Value, expected: Value| {
        let id = format!("{op}.{seq}");
        seq += 1;
        let req = serde_json::to_string(&(1, &id, op, args)).unwrap();
        sink.push(id, req, expected);
    };
    let anchors = [None, Some(false), Some(true)];
    for writer in anchors {
        for admission in anchors {
            let shift = classify_anchor_shift(writer, admission);
            cov.anchor[shift as usize] += 1;
            push(
                "SC.anchor",
                json!([writer.as_slice(), admission.as_slice()]),
                encode_shift(shift),
            );
        }
    }

    let mut lane = |devices: [(i64, i64); 3], mask: u8| {
        let gates = std::array::from_fn(|i| LaneGate {
            device: devices[i].0,
            live_device: devices[i].1,
            inode_matches: mask & (1 << i) != 0,
        });
        let input = LaneShiftInput {
            gates,
            state_valid: mask & 8 != 0,
            shift_permitted: mask & 16 != 0,
            parent_matches: mask & 32 != 0,
            binding_matches: mask & 64 != 0,
            anchors_match: mask & 128 != 0,
        };
        let shift = classify_lane_shift(&input);
        let branch = match shift {
            Shift::Exact => 0,
            Shift::Uniform => 1,
            Shift::Unsupported if !input.state_valid => 2,
            Shift::Unsupported if gates.iter().any(|g| !g.inode_matches) => 3,
            Shift::Unsupported => 4,
            Shift::PartialRefresh => panic!("lane shift cannot be partial"),
        };
        cov.lane[branch] += 1;
        push(
            "SC.lane",
            json!([
                encode_gate(gates[0]),
                encode_gate(gates[1]),
                encode_gate(gates[2]),
                input.state_valid,
                input.shift_permitted,
                input.parent_matches,
                input.binding_matches,
                input.anchors_match
            ]),
            encode_shift(shift),
        );
    };
    for bits in 0..64i64 {
        let devices = std::array::from_fn(|i| ((bits >> i) & 1, (bits >> (i + 3)) & 1));
        for mask in 0..=u8::MAX {
            lane(devices, mask);
        }
    }
    for device in [i64::MIN, -1, 0, i64::MAX] {
        for live_device in [i64::MIN, -1, 0, i64::MAX] {
            lane([(device, live_device); 3], u8::MAX);
        }
    }

    for version in FORMATS {
        for lane in SHIFTS {
            for anchor in SHIFTS {
                let shift = combine_source_shifts(lane, anchor, version);
                cov.combine[4 * usize::from(version >= 4) + shift as usize] += 1;
                push(
                    "SC.combine",
                    json!([
                        encode_shift(lane),
                        encode_shift(anchor),
                        encode_i64(version)
                    ]),
                    encode_shift(shift),
                );
            }
        }
    }

    for revision in [i64::MIN, -1, 0, 1, i64::MAX - 1, i64::MAX] {
        for mask in 0..16 {
            let input = LaneCasInput {
                revision,
                paused: mask & 1 != 0,
                requested: mask & 2 != 0,
                token_matches: mask & 4 != 0,
                post_commit_verified: mask & 8 != 0,
            };
            let decision = decide_lane_cas(input);
            let branch = match decision.outcome {
                LaneCasOutcome::CommitUncertain if decision.revision != revision => 6,
                outcome => outcome as usize,
            };
            cov.cas[branch] += 1;
            push(
                "SC.cas",
                json!([
                    encode_i64(revision),
                    input.paused,
                    input.requested,
                    input.token_matches,
                    input.post_commit_verified
                ]),
                json!([
                    encode_u8(decision.outcome as u8),
                    encode_i64(decision.revision),
                    decision.paused
                ]),
            );
        }
    }

    let mut seal = |obs: SealObservation| {
        let encoded = match obs {
            Ok(None) => json!([encode_u8(0)]),
            Err(()) => json!([encode_u8(1)]),
            Ok(Some(s)) => json!([
                encode_u8(2),
                encode_i64(s.source),
                encode_opt_i64(s.target),
                s.exact_keys,
                s.evidence_valid,
                s.token_matches,
                s.complete
            ]),
        };
        let result = classify_seal_admissibility(obs);
        let (branch, code, complete, target) = match result {
            SealAdmissibility::Absent => (0, 0, None, None),
            SealAdmissibility::Unreadable => (1, 1, None, None),
            SealAdmissibility::Invalid => (2, 2, None, None),
            SealAdmissibility::TokenMismatch { complete } => {
                (3 + usize::from(complete), 3, Some(complete), None)
            }
            SealAdmissibility::Recoverable { target } => {
                let branch = match target {
                    3 => 5,
                    4 => 6,
                    CURRENT_JOURNAL_FORMAT => 7,
                    _ => panic!("unexpected seal target {target}"),
                };
                (branch, 4, None, Some(target))
            }
        };
        cov.seal[branch] += 1;
        push(
            "SC.seal",
            json!([encoded]),
            json!([
                encode_u8(code),
                complete.as_slice(),
                encode_opt_i64(target),
                result.blocks_cleanup()
            ]),
        );
    };
    seal(Ok(None));
    seal(Err(()));
    for source in FORMATS {
        for target in std::iter::once(None).chain(FORMATS.map(Some)) {
            for mask in 0..16 {
                seal(Ok(Some(SealRecord {
                    source,
                    target,
                    exact_keys: mask & 1 != 0,
                    evidence_valid: mask & 2 != 0,
                    token_matches: mask & 4 != 0,
                    complete: mask & 8 != 0,
                })));
            }
        }
    }
}
