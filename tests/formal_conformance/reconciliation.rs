use crate::decision::reconciliation::{
    Decay as RDecay, Dispatch as RDispatch, Job as RJob, JudgeAction as RJudgeAction,
    Observation as RObservation, Page as RPage, Response as RResponse, Settlement as RSettlement,
    Streak as RStreak, Target as RTarget, admit as r_admit, child_depth as r_child_depth,
    closed as r_closed, decay as r_decay, judge as r_judge, send as r_send, streak as r_streak,
};
use crate::{
    Rng, VectorSink, encode_i64, encode_opt_i64, encode_opt_u8, encode_opt_u64, encode_u8,
    encode_u16,
};
use serde_json::{Value, json};

fn r_target_ord(t: RTarget) -> usize {
    match t {
        RTarget::None => 0,
        RTarget::Pending => 1,
        RTarget::Prepared => 2,
    }
}

fn r_page_ord(p: RPage) -> usize {
    match p {
        RPage::None => 0,
        RPage::Found => 1,
        RPage::CompleteAbsent => 2,
        RPage::Partial => 3,
        RPage::Invalid => 4,
    }
}

fn r_judge_action_ord(a: RJudgeAction) -> usize {
    match a {
        RJudgeAction::Idle => 0,
        RJudgeAction::Consume => 1,
        RJudgeAction::ConfirmAbsent => 2,
        RJudgeAction::Pace => 3,
        RJudgeAction::Refresh => 4,
    }
}

fn r_streak_ord(s: RStreak) -> usize {
    match s {
        RStreak::Zero => 0,
        RStreak::One => 1,
        RStreak::Two => 2,
    }
}

fn r_response_ord(r: RResponse) -> usize {
    match r {
        RResponse::Missing404 => 0,
        RResponse::Other404 => 1,
        RResponse::Server5xx => 2,
        RResponse::Transport => 3,
        RResponse::Other => 4,
    }
}

fn encode_r_obs(o: RObservation) -> Value {
    json!([[r_response_ord(o.response)], o.complete, o.cancelled])
}

fn encode_r_job(j: &RJob) -> Value {
    json!([
        j.pending_job,
        j.no_tx,
        j.revision_match,
        j.authority_match,
        j.trusted_clock,
        j.current_evidence,
        j.historical,
        j.nonblocking,
        j.open_capacity,
        j.in_flight,
        j.active_sequence,
        j.obs_preserves,
        j.read_preserves,
        [r_streak_ord(j.streak)],
        encode_opt_i64(j.bound_since),
        encode_i64(j.first),
        encode_i64(j.last_result),
        encode_i64(j.started),
        encode_i64(j.now),
        encode_opt_i64(j.last_job_ok),
        encode_opt_i64(j.last_origin_ok),
        encode_u16(j.jitter)
    ])
}

fn encode_r_decay(d: RDecay) -> Value {
    match d {
        RDecay::Ordinary => json!([0]),
        RDecay::Paced(cadence, due_at) => json!([1, encode_i64(cadence), encode_i64(due_at)]),
        RDecay::Retired => json!([2]),
    }
}

fn encode_r_settlement(s: RSettlement) -> Value {
    json!([
        s.confirmed,
        s.tx,
        encode_opt_u64(s.epoch),
        encode_opt_u64(s.latest),
        encode_i64(s.updated),
        encode_i64(s.now)
    ])
}

fn encode_r_dispatch(d: &RDispatch) -> Value {
    json!([
        d.authority,
        d.account,
        d.lane,
        d.generation,
        d.revision,
        d.work_current,
        d.enabled,
        d.permit,
        d.deadline,
        d.cadence,
        d.floor,
        d.capacity,
        d.risk,
        d.committed,
        d.witness
    ])
}

#[derive(Default)]
pub(crate) struct Coverage {
    r_child_some: usize,
    r_child_none: usize,
    r_judge_actions: [usize; 5],
    r_streak_counts: [usize; 3],
    r_decay_ordinary: usize,
    r_decay_paced_6h: usize,
    r_decay_paced_24h: usize,
    r_decay_retired: usize,
    r_decay_wide: usize,
    r_closed_true: usize,
    r_closed_false: usize,
    r_closed_wide: usize,
    r_admit_true: usize,
    r_admit_false: usize,
    r_admit_wide: usize,
    r_send_true: usize,
    r_send_false: usize,
    r_send_wide: usize,
}

impl Coverage {
    fn record_r_child(&mut self, res: Option<u8>) {
        if res.is_some() {
            self.r_child_some += 1;
        } else {
            self.r_child_none += 1;
        }
    }

    fn record_r_judge(&mut self, res: RJudgeAction) {
        self.r_judge_actions[r_judge_action_ord(res)] += 1;
    }

    fn record_r_streak(&mut self, res: RStreak) {
        self.r_streak_counts[r_streak_ord(res)] += 1;
    }

    fn record_r_decay(&mut self, res: RDecay) {
        match res {
            RDecay::Ordinary => self.r_decay_ordinary += 1,
            RDecay::Paced(21_600, _) => self.r_decay_paced_6h += 1,
            RDecay::Paced(86_400, _) => self.r_decay_paced_24h += 1,
            RDecay::Paced(_, _) => unreachable!(),
            RDecay::Retired => self.r_decay_retired += 1,
        }
    }

    fn record_r_closed(&mut self, res: bool) {
        if res {
            self.r_closed_true += 1;
        } else {
            self.r_closed_false += 1;
        }
    }

    fn record_r_admit(&mut self, res: bool) {
        if res {
            self.r_admit_true += 1;
        } else {
            self.r_admit_false += 1;
        }
    }

    fn record_r_send(&mut self, res: bool) {
        if res {
            self.r_send_true += 1;
        } else {
            self.r_send_false += 1;
        }
    }

    pub(crate) fn assert_complete(&self) {
        assert!(self.r_child_some > 0 && self.r_child_none > 0);
        for (i, &cnt) in self.r_judge_actions.iter().enumerate() {
            assert!(cnt > 0, "R.judge missing action ordinal {i}");
        }
        for (i, &cnt) in self.r_streak_counts.iter().enumerate() {
            assert!(cnt > 0, "R.streak missing ordinal {i}");
        }
        assert!(self.r_decay_ordinary > 0);
        assert!(self.r_decay_paced_6h > 0);
        assert!(self.r_decay_paced_24h > 0);
        assert!(self.r_decay_retired > 0);
        assert!(self.r_decay_wide >= 4096);
        assert!(self.r_closed_true > 0 && self.r_closed_false > 0);
        assert!(self.r_closed_wide >= 4096);
        assert!(self.r_admit_true > 0 && self.r_admit_false > 0);
        assert!(self.r_admit_wide >= 4096);
        assert!(self.r_send_true > 0 && self.r_send_false > 0);
        assert!(self.r_send_wide >= 4096);
    }

    pub(crate) fn total(&self) -> usize {
        let r_judge_sum: usize = self.r_judge_actions.iter().sum();
        self.r_child_some
            + self.r_child_none
            + r_judge_sum
            + self.r_streak_counts.iter().sum::<usize>()
            + self.r_decay_ordinary
            + self.r_decay_paced_6h
            + self.r_decay_paced_24h
            + self.r_decay_retired
            + self.r_closed_true
            + self.r_closed_false
            + self.r_admit_true
            + self.r_admit_false
            + self.r_send_true
            + self.r_send_false
    }
}

pub(crate) fn push_vectors(sink: &mut VectorSink, cov: &mut Coverage) {
    let mut rc_seq = 0usize;
    for depth in 0u8..=255 {
        for complete in [false, true] {
            for cycle in [false, true] {
                rc_seq += 1;
                let id = format!("r.child.{rc_seq}");
                let res = r_child_depth(depth, complete, cycle);
                cov.record_r_child(res);
                let req = json!([1, id, "R.child_depth", [encode_u8(depth), complete, cycle]])
                    .to_string();
                sink.push(id, req, encode_opt_u8(res));
            }
        }
    }

    let mut rj_seq = 0usize;
    for target in [RTarget::None, RTarget::Pending, RTarget::Prepared] {
        for page in [
            RPage::None,
            RPage::Found,
            RPage::CompleteAbsent,
            RPage::Partial,
            RPage::Invalid,
        ] {
            for current in [false, true] {
                for due in [false, true] {
                    rj_seq += 1;
                    let id = format!("r.judge.{rj_seq}");
                    let res = r_judge(target, page, current, due);
                    cov.record_r_judge(res);
                    let req = json!([
                        1,
                        id,
                        "R.judge",
                        [[r_target_ord(target)], [r_page_ord(page)], current, due]
                    ])
                    .to_string();
                    sink.push(id, req, json!([r_judge_action_ord(res)]));
                }
            }
        }
    }

    let mut rs_seq = 0usize;
    for before in [RStreak::Zero, RStreak::One, RStreak::Two] {
        for response in [
            RResponse::Missing404,
            RResponse::Other404,
            RResponse::Server5xx,
            RResponse::Transport,
            RResponse::Other,
        ] {
            for complete in [false, true] {
                for cancelled in [false, true] {
                    rs_seq += 1;
                    let id = format!("r.streak.{rs_seq}");
                    let obs = RObservation {
                        response,
                        complete,
                        cancelled,
                    };
                    let res = r_streak(before, obs);
                    cov.record_r_streak(res);
                    let req = json!([
                        1,
                        id,
                        "R.streak",
                        [[r_streak_ord(before)], encode_r_obs(obs)]
                    ])
                    .to_string();
                    sink.push(id, req, json!([r_streak_ord(res)]));
                }
            }
        }
    }

    let mut rd_seq = 0usize;
    let base_job = RJob {
        pending_job: true,
        no_tx: true,
        revision_match: true,
        authority_match: true,
        trusted_clock: true,
        current_evidence: true,
        historical: true,
        nonblocking: true,
        open_capacity: true,
        in_flight: false,
        active_sequence: false,
        obs_preserves: true,
        read_preserves: true,
        streak: RStreak::Two,
        bound_since: Some(50),
        first: 100,
        last_result: 200,
        started: 300,
        now: 2_600_000,
        last_job_ok: Some(100),
        last_origin_ok: Some(2_599_900),
        jitter: 150,
    };
    assert_eq!(r_decay(&base_job), RDecay::Retired);
    let paced_6h = RDecay::Paced(21_600, 300 + 21_600 + 150);
    let paced_24h = RDecay::Paced(86_400, 300 + 86_400 + 150);
    let canonical_decay_cases = vec![
        (base_job, RDecay::Retired),
        (
            RJob {
                pending_job: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                no_tx: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                revision_match: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                authority_match: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                trusted_clock: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                current_evidence: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                historical: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                nonblocking: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                open_capacity: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                in_flight: true,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                active_sequence: true,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                obs_preserves: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                read_preserves: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                streak: RStreak::One,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                streak: RStreak::Zero,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                bound_since: None,
                ..base_job
            },
            RDecay::Retired,
        ),
        (
            RJob {
                bound_since: Some(-1),
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                bound_since: Some(base_job.now + 1),
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                bound_since: None,
                first: -1,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                first: 49,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                first: base_job.now + 1,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                last_result: -1,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                last_result: base_job.now + 1,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                started: -1,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                started: base_job.now + 1,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                now: 50 + 86_399,
                last_origin_ok: Some(50 + 86_399 - 100),
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                now: 50 + 86_400,
                last_origin_ok: Some(50 + 86_400 - 100),
                ..base_job
            },
            paced_6h,
        ),
        (
            RJob {
                now: 50 + 7 * 86_400 - 1,
                last_origin_ok: Some(50 + 7 * 86_400 - 101),
                ..base_job
            },
            paced_6h,
        ),
        (
            RJob {
                now: 50 + 7 * 86_400,
                last_origin_ok: Some(50 + 7 * 86_400 - 100),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                now: 50 + 14 * 86_400 - 1,
                last_origin_ok: Some(50 + 14 * 86_400 - 101),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                now: 50 + 14 * 86_400,
                last_origin_ok: Some(50 + 14 * 86_400 - 100),
                ..base_job
            },
            RDecay::Retired,
        ),
        (
            RJob {
                last_origin_ok: None,
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_origin_ok: Some(-1),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_origin_ok: Some(base_job.now + 1),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_origin_ok: Some(base_job.now - 86_401),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_origin_ok: Some(base_job.now - 86_400),
                ..base_job
            },
            RDecay::Retired,
        ),
        (
            RJob {
                last_origin_ok: Some(base_job.now),
                ..base_job
            },
            RDecay::Retired,
        ),
        (
            RJob {
                last_job_ok: None,
                ..base_job
            },
            RDecay::Retired,
        ),
        (
            RJob {
                last_job_ok: Some(-1),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_job_ok: Some(base_job.now + 1),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_job_ok: Some(base_job.now - 7 * 86_400 + 1),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_job_ok: Some(base_job.now - 7 * 86_400),
                ..base_job
            },
            RDecay::Retired,
        ),
        (
            RJob {
                nonblocking: false,
                last_origin_ok: Some(base_job.now),
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                open_capacity: false,
                last_job_ok: None,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                in_flight: true,
                last_origin_ok: None,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                first: 49,
                last_origin_ok: Some(base_job.now),
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                last_origin_ok: Some(base_job.now - 86_401),
                last_job_ok: Some(base_job.now - 7 * 86_400),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_origin_ok: Some(base_job.now),
                last_job_ok: Some(base_job.now - 7 * 86_400 + 1),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_origin_ok: None,
                last_job_ok: Some(base_job.now),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_origin_ok: None,
                jitter: 0,
                ..base_job
            },
            RDecay::Paced(86_400, 300 + 86_400),
        ),
        (
            RJob {
                last_origin_ok: None,
                jitter: 300,
                ..base_job
            },
            RDecay::Paced(86_400, 300 + 86_400 + 300),
        ),
        (
            RJob {
                last_origin_ok: None,
                jitter: 301,
                ..base_job
            },
            RDecay::Paced(86_400, 300 + 86_400 + 300),
        ),
        (
            RJob {
                last_origin_ok: None,
                jitter: u16::MAX,
                ..base_job
            },
            RDecay::Paced(86_400, 300 + 86_400 + 300),
        ),
        (
            RJob {
                bound_since: Some(0),
                first: 0,
                last_result: i64::MAX,
                started: i64::MAX - 10,
                now: i64::MAX,
                last_job_ok: None,
                last_origin_ok: None,
                jitter: 300,
                ..base_job
            },
            RDecay::Paced(86_400, i64::MAX),
        ),
        (
            RJob {
                bound_since: Some(i64::MIN),
                first: i64::MIN,
                last_result: i64::MIN,
                started: i64::MIN,
                now: i64::MIN,
                ..base_job
            },
            RDecay::Ordinary,
        ),
    ];
    let mut decay_cases = Vec::with_capacity(canonical_decay_cases.len() + 4096);
    for (idx, (job, expected)) in canonical_decay_cases.into_iter().enumerate() {
        assert_eq!(
            r_decay(&job),
            expected,
            "canonical decay vector {idx} diverged"
        );
        decay_cases.push(job);
    }
    let mut r_rng = Rng::new(0x52_44_45_43_41_59_00_01);
    for idx in 0..4096 {
        let mode = idx % 8;
        let pick_i64 = |rng: &mut Rng| -> i64 {
            match rng.next_u64() % 6 {
                0 => (rng.next_u64() % 2_000_000) as i64,
                1 => (rng.next_u64() % (20 * 86_400)) as i64,
                2 => -((rng.next_u64() % 100_000) as i64),
                3 => i64::MAX - (rng.next_u64() % 200_000) as i64,
                4 => i64::MIN + (rng.next_u64() % 200_000) as i64,
                _ => rng.next_u64() as i64,
            }
        };
        let job = if mode < 5 {
            let since = (r_rng.next_u64() % 5_000_000) as i64;
            let age = match mode {
                0 => (r_rng.next_u64() % 86_400) as i64,
                1 => (86_400 + r_rng.next_u64() % (6 * 86_400)) as i64,
                2 => (7 * 86_400 + r_rng.next_u64() % (7 * 86_400)) as i64,
                3 => (14 * 86_400 + r_rng.next_u64() % (30 * 86_400)) as i64,
                _ => (14 * 86_400 + r_rng.next_u64() % (30 * 86_400)) as i64,
            };
            let now = since + age;
            let first = since + (r_rng.next_u64() % (age as u64 + 1)) as i64;
            let last_result = (r_rng.next_u64() % (now as u64 + 1)) as i64;
            let started = (r_rng.next_u64() % (now as u64 + 1)) as i64;
            let bound_since = if r_rng.next_bool() { Some(since) } else { None };
            let first_adj = if bound_since.is_none() { since } else { first };
            let last_origin_ok = match r_rng.next_u64() % 4 {
                0 => None,
                1 => Some(now - (r_rng.next_u64() % 86_401) as i64),
                2 => Some(now - (86_401 + r_rng.next_u64() % 200_000) as i64),
                _ => Some(now + 10),
            };
            let last_job_ok = match r_rng.next_u64() % 4 {
                0 => None,
                1 => Some((now - (7 * 86_400 + r_rng.next_u64() % 200_000) as i64).max(0)),
                2 => Some(now - (r_rng.next_u64() % (7 * 86_400)) as i64),
                _ => Some(-5),
            };
            let mut j = RJob {
                pending_job: true,
                no_tx: true,
                revision_match: true,
                authority_match: true,
                trusted_clock: true,
                current_evidence: true,
                historical: true,
                nonblocking: true,
                open_capacity: true,
                in_flight: false,
                active_sequence: false,
                obs_preserves: true,
                read_preserves: true,
                streak: RStreak::Two,
                bound_since,
                first: first_adj,
                last_result,
                started,
                now,
                last_job_ok,
                last_origin_ok,
                jitter: (r_rng.next_u64() % 512) as u16,
            };
            if mode == 4 {
                match r_rng.next_u64() % 14 {
                    0 => j.pending_job = false,
                    1 => j.no_tx = false,
                    2 => j.revision_match = false,
                    3 => j.authority_match = false,
                    4 => j.trusted_clock = false,
                    5 => j.current_evidence = false,
                    6 => j.historical = false,
                    7 => j.nonblocking = false,
                    8 => j.open_capacity = false,
                    9 => j.in_flight = true,
                    10 => j.active_sequence = true,
                    11 => j.obs_preserves = false,
                    12 => j.read_preserves = false,
                    _ => j.streak = RStreak::One,
                }
            }
            j
        } else {
            let st = match r_rng.next_u64() % 3 {
                0 => RStreak::Zero,
                1 => RStreak::One,
                _ => RStreak::Two,
            };
            RJob {
                pending_job: r_rng.next_bool(),
                no_tx: r_rng.next_bool(),
                revision_match: r_rng.next_bool(),
                authority_match: r_rng.next_bool(),
                trusted_clock: r_rng.next_bool(),
                current_evidence: r_rng.next_bool(),
                historical: r_rng.next_bool(),
                nonblocking: r_rng.next_bool(),
                open_capacity: r_rng.next_bool(),
                in_flight: r_rng.next_bool(),
                active_sequence: r_rng.next_bool(),
                obs_preserves: r_rng.next_bool(),
                read_preserves: r_rng.next_bool(),
                streak: st,
                bound_since: if r_rng.next_bool() {
                    Some(pick_i64(&mut r_rng))
                } else {
                    None
                },
                first: pick_i64(&mut r_rng),
                last_result: pick_i64(&mut r_rng),
                started: pick_i64(&mut r_rng),
                now: pick_i64(&mut r_rng),
                last_job_ok: if r_rng.next_bool() {
                    Some(pick_i64(&mut r_rng))
                } else {
                    None
                },
                last_origin_ok: if r_rng.next_bool() {
                    Some(pick_i64(&mut r_rng))
                } else {
                    None
                },
                jitter: r_rng.next_u64() as u16,
            }
        };
        cov.r_decay_wide += 1;
        decay_cases.push(job);
    }
    for job in decay_cases {
        rd_seq += 1;
        let id = format!("r.decay.{rd_seq}");
        let res = r_decay(&job);
        cov.record_r_decay(res);
        let req = json!([1, id, "R.decay", [encode_r_job(&job)]]).to_string();
        sink.push(id, req, encode_r_decay(res));
    }

    let mut rcl_seq = 0usize;
    let canonical_closed_cases = vec![
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(14),
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: false,
                tx: true,
                epoch: Some(10),
                latest: Some(14),
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: false,
                epoch: Some(10),
                latest: Some(14),
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: None,
                latest: Some(14),
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: None,
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(9),
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(13),
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(15),
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(0),
                latest: Some(3),
                updated: 0,
                now: 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(0),
                latest: Some(4),
                updated: 0,
                now: 21_600,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(14),
                updated: 1_000,
                now: 999,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(14),
                updated: 1_000,
                now: 1_000 + 21_599,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(14),
                updated: 1_000,
                now: 1_000 + 21_601,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX),
                latest: Some(u64::MAX),
                updated: 0,
                now: 21_600,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX),
                latest: Some(u64::MAX),
                updated: 0,
                now: 21_599,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX),
                latest: Some(u64::MAX - 1),
                updated: 0,
                now: 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX - 3),
                latest: Some(u64::MAX),
                updated: 0,
                now: 21_600,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX - 3),
                latest: Some(u64::MAX - 1),
                updated: 0,
                now: 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX - 4),
                latest: Some(u64::MAX),
                updated: 0,
                now: i64::MAX,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX - 4),
                latest: Some(u64::MAX - 1),
                updated: 0,
                now: 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX - 5),
                latest: Some(u64::MAX - 1),
                updated: 0,
                now: 21_600,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX - 5),
                latest: Some(u64::MAX - 2),
                updated: 0,
                now: 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: -1,
                now: 21_598,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: -1,
                now: 21_599,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: -1,
                now: 100_000,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: -30_000,
                now: -8_401,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: -30_000,
                now: -8_400,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: i64::MIN,
                now: 0,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: i64::MIN,
                now: i64::MIN + 21_599,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: i64::MIN,
                now: i64::MIN + 21_600,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: i64::MIN,
                now: i64::MAX,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: i64::MAX,
                now: i64::MIN,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: i64::MAX - 21_600,
                now: i64::MAX,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: i64::MAX - 21_599,
                now: i64::MAX,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: -10,
                now: i64::MAX,
            },
            true,
        ),
    ];
    let mut closed_cases = Vec::with_capacity(canonical_closed_cases.len() + 4096);
    for (idx, (s, expected)) in canonical_closed_cases.into_iter().enumerate() {
        assert_eq!(
            r_closed(s),
            expected,
            "canonical closed vector {idx} diverged"
        );
        closed_cases.push(s);
    }
    let mut rc_rng = Rng::new(0x52_43_4C_4F_53_45_44_01);
    for idx in 0..4096 {
        let s = if idx % 2 == 0 {
            let ep = rc_rng.next_u64() % 1_000_000;
            let lag = rc_rng.next_u64() % 10;
            let upd = (rc_rng.next_u64() % 10_000_000) as i64;
            let age = (rc_rng.next_u64() % 50_000) as i64;
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(ep),
                latest: Some(ep + lag),
                updated: upd,
                now: upd + age,
            }
        } else {
            let pick_opt_u64 = |rng: &mut Rng| -> Option<u64> {
                match rng.next_u64() % 5 {
                    0 => None,
                    1 => Some(u64::MAX - (rng.next_u64() % 10)),
                    2 => Some(0),
                    _ => Some(rng.next_u64()),
                }
            };
            let pick_i64 = |rng: &mut Rng| -> i64 {
                match rng.next_u64() % 5 {
                    0 => i64::MIN + (rng.next_u64() % 100_000) as i64,
                    1 => i64::MAX - (rng.next_u64() % 100_000) as i64,
                    2 => -((rng.next_u64() % 50_000) as i64),
                    3 => (rng.next_u64() % 50_000) as i64,
                    _ => rng.next_u64() as i64,
                }
            };
            RSettlement {
                confirmed: rc_rng.next_bool(),
                tx: rc_rng.next_bool(),
                epoch: pick_opt_u64(&mut rc_rng),
                latest: pick_opt_u64(&mut rc_rng),
                updated: pick_i64(&mut rc_rng),
                now: pick_i64(&mut rc_rng),
            }
        };
        cov.r_closed_wide += 1;
        closed_cases.push(s);
    }
    for s in closed_cases {
        rcl_seq += 1;
        let id = format!("r.closed.{rcl_seq}");
        let res = r_closed(s);
        cov.record_r_closed(res);
        let req = json!([1, id, "R.closed", [encode_r_settlement(s)]]).to_string();
        sink.push(id, req, json!(res));
    }

    let mut rad_seq = 0usize;
    let mut rsd_seq = 0usize;
    let all_true_dispatch = RDispatch {
        authority: true,
        account: true,
        lane: true,
        generation: true,
        revision: true,
        work_current: true,
        enabled: true,
        permit: true,
        deadline: true,
        cadence: true,
        floor: true,
        capacity: true,
        risk: true,
        committed: true,
        witness: true,
    };
    let mut dispatch_cases = vec![all_true_dispatch];
    for bit in 0..15 {
        let mut d = all_true_dispatch;
        match bit {
            0 => d.authority = false,
            1 => d.account = false,
            2 => d.lane = false,
            3 => d.generation = false,
            4 => d.revision = false,
            5 => d.work_current = false,
            6 => d.enabled = false,
            7 => d.permit = false,
            8 => d.deadline = false,
            9 => d.cadence = false,
            10 => d.floor = false,
            11 => d.capacity = false,
            12 => d.risk = false,
            13 => d.committed = false,
            _ => d.witness = false,
        }
        dispatch_cases.push(d);
    }
    let mut rd_rng = Rng::new(0x52_44_49_53_50_41_54_01);
    for idx in 0..4096 {
        let d = if idx % 16 == 0 {
            all_true_dispatch
        } else if idx % 16 == 1 {
            RDispatch {
                committed: false,
                ..all_true_dispatch
            }
        } else if idx % 16 == 2 {
            RDispatch {
                witness: false,
                ..all_true_dispatch
            }
        } else {
            let bits = rd_rng.next_u64();
            RDispatch {
                authority: (bits & (1 << 0)) != 0,
                account: (bits & (1 << 1)) != 0,
                lane: (bits & (1 << 2)) != 0,
                generation: (bits & (1 << 3)) != 0,
                revision: (bits & (1 << 4)) != 0,
                work_current: (bits & (1 << 5)) != 0,
                enabled: (bits & (1 << 6)) != 0,
                permit: (bits & (1 << 7)) != 0,
                deadline: (bits & (1 << 8)) != 0,
                cadence: (bits & (1 << 9)) != 0,
                floor: (bits & (1 << 10)) != 0,
                capacity: (bits & (1 << 11)) != 0,
                risk: (bits & (1 << 12)) != 0,
                committed: (bits & (1 << 13)) != 0,
                witness: (bits & (1 << 14)) != 0,
            }
        };
        cov.r_admit_wide += 1;
        cov.r_send_wide += 1;
        dispatch_cases.push(d);
    }
    for d in dispatch_cases {
        rad_seq += 1;
        let id = format!("r.admit.{rad_seq}");
        let res = r_admit(&d);
        cov.record_r_admit(res);
        let req = json!([1, id, "R.admit", [encode_r_dispatch(&d)]]).to_string();
        sink.push(id, req, json!(res));

        rsd_seq += 1;
        let id = format!("r.send.{rsd_seq}");
        let res = r_send(&d);
        cov.record_r_send(res);
        let req = json!([1, id, "R.send", [encode_r_dispatch(&d)]]).to_string();
        sink.push(id, req, json!(res));
    }
}
