use crate::decision::read_demand::{
    Admission, MAX_CLASSES, MAX_GROUPS, Plan, ReadDemand, Urgency, admit_read, fair_commit_mask,
};
use crate::{Rng, VectorSink, encode_opt_u8, encode_opt_u64, encode_u8, encode_u64};
use serde_json::json;

#[derive(Default)]
pub(crate) struct Coverage {
    stale: usize,
    invalid_group: usize,
    invalid_class: usize,
    expired: usize,
    floor: usize,
    service: usize,
    join: usize,
    join_occupied: usize,
    pressure: usize,
    slot_busy: usize,
    probe_busy: usize,
    probe: usize,
    dispatch: usize,
    denied: usize,
    missing_winner: usize,
    invalid_winner: usize,
    no_reset: usize,
    partial_reset: usize,
    full_reset: usize,
}

impl Coverage {
    pub(crate) fn assert_complete(&self) {
        assert!(self.stale > 0);
        assert!(self.invalid_group > 0);
        assert!(self.invalid_class > 0);
        assert!(self.expired > 0);
        assert!(self.floor > 0);
        assert!(self.service > 0);
        assert!(self.join > 0);
        assert!(self.join_occupied > 0);
        assert!(self.pressure > 0);
        assert!(self.slot_busy > 0);
        assert!(self.probe_busy > 0);
        assert!(self.probe > 0);
        assert!(self.dispatch > 0);
        assert!(self.denied > 0);
        assert!(self.missing_winner > 0);
        assert!(self.invalid_winner > 0);
        assert!(self.no_reset > 0);
        assert!(self.partial_reset > 0);
        assert!(self.full_reset > 0);
    }

    pub(crate) fn total(&self) -> usize {
        self.stale
            + self.invalid_group
            + self.invalid_class
            + self.expired
            + self.floor
            + self.service
            + self.join
            + self.join_occupied
            + self.pressure
            + self.slot_busy
            + self.probe_busy
            + self.probe
            + self.dispatch
            + self.denied
            + self.missing_winner
            + self.invalid_winner
            + self.no_reset
            + self.partial_reset
            + self.full_reset
    }

    fn record_plan(&mut self, now: u64, d: ReadDemand, a: Admission, plan: Plan) {
        match plan {
            Plan::Dispatch => self.dispatch += 1,
            Plan::Join if !a.slot_free => self.join_occupied += 1,
            Plan::Join => self.join += 1,
            Plan::Probe => self.probe += 1,
            Plan::DeferUntil(_) if !a.current => self.stale += 1,
            Plan::DeferUntil(_) if d.group >= MAX_GROUPS => self.invalid_group += 1,
            Plan::DeferUntil(_) if d.class >= MAX_CLASSES => self.invalid_class += 1,
            Plan::DeferUntil(_) if d.valid_before.is_some_and(|c| now >= c) => self.expired += 1,
            Plan::DeferUntil(_) if d.floor > now && d.floor >= d.service_at => self.floor += 1,
            Plan::DeferUntil(_) if d.service_at > now => self.service += 1,
            Plan::DeferUntil(_) if a.pressure_until > now => self.pressure += 1,
            Plan::DeferUntil(_) if !a.slot_free => self.slot_busy += 1,
            Plan::DeferUntil(_) => {
                assert!(a.probe_required && !a.probe_free);
                self.probe_busy += 1;
            }
        }
    }
}

pub(crate) fn push_vectors(sink: &mut VectorSink, rng: &mut Rng, cov: &mut Coverage) {
    let mut seq = 0usize;
    let mut push_plan = |now: u64, d: ReadDemand, a: Admission| {
        let plan = admit_read(now, d, a);
        cov.record_plan(now, d, a, plan);
        let (code, until) = match plan {
            Plan::Dispatch => (0, None),
            Plan::Join => (1, None),
            Plan::DeferUntil(tick) => (2, Some(tick)),
            Plan::Probe => (3, None),
        };
        let id = format!("D.plan.{seq}");
        seq += 1;
        let req = json!([
            1,
            id,
            "D.plan",
            [
                encode_u64(now),
                [
                    encode_u64(d.floor),
                    encode_u64(d.service_at),
                    encode_u64(d.latest_start),
                    encode_opt_u64(d.valid_before),
                    encode_u8(d.urgency as u8),
                    encode_u8(d.group),
                    encode_u8(d.class)
                ],
                [
                    a.current,
                    a.joinable,
                    a.slot_free,
                    encode_u64(a.pressure_until),
                    a.probe_required,
                    a.probe_free,
                    encode_u64(a.reconsider_at)
                ]
            ]
        ])
        .to_string();
        sink.push(id, req, json!([encode_u8(code), encode_opt_u64(until)]));
    };

    for now in [0, 100, u64::MAX - 1] {
        let next = now + 1;
        let d = ReadDemand {
            floor: now,
            service_at: now,
            latest_start: 0,
            valid_before: Some(next),
            urgency: Urgency::Blocking,
            group: 2,
            class: 5,
        };
        let a = Admission {
            current: true,
            joinable: true,
            slot_free: false,
            pressure_until: next,
            probe_required: true,
            probe_free: false,
            reconsider_at: 42,
        };
        // Join takes precedence over pressure and both resource gates.
        for pressure_until in [now, next] {
            for flags in 0..16 {
                push_plan(
                    now,
                    d,
                    Admission {
                        joinable: flags & 1 != 0,
                        slot_free: flags & 2 != 0,
                        probe_required: flags & 4 != 0,
                        probe_free: flags & 8 != 0,
                        pressure_until,
                        ..a
                    },
                );
            }
        }
        // Invalid beats due; future floor or service beats an otherwise eligible join.
        let future = ReadDemand { floor: next, ..d };
        push_plan(
            now,
            future,
            Admission {
                current: false,
                ..a
            },
        );
        push_plan(now, ReadDemand { group: 3, ..future }, a);
        push_plan(now, ReadDemand { class: 6, ..future }, a);
        push_plan(
            now,
            ReadDemand {
                valid_before: Some(now),
                ..future
            },
            a,
        );
        push_plan(now, future, a);
        push_plan(
            now,
            ReadDemand {
                service_at: next,
                ..d
            },
            a,
        );
        push_plan(next, d, a);
        push_plan(
            next,
            ReadDemand {
                valid_before: None,
                ..d
            },
            a,
        );
    }

    for _ in 0..256 {
        let now = rng.next_u64();
        let d = ReadDemand {
            floor: rng.next_u64(),
            service_at: rng.next_u64(),
            latest_start: rng.next_u64(),
            valid_before: rng.next_bool().then(|| rng.next_u64()),
            urgency: match rng.next_u64() % 4 {
                0 => Urgency::Blocking,
                1 => Urgency::Targeted,
                2 => Urgency::Discovery,
                _ => Urgency::Background,
            },
            group: (rng.next_u64() % 4) as u8,
            class: (rng.next_u64() % 7) as u8,
        };
        let a = Admission {
            current: rng.next_bool(),
            joinable: rng.next_bool(),
            slot_free: rng.next_bool(),
            pressure_until: rng.next_u64(),
            probe_required: rng.next_bool(),
            probe_free: rng.next_bool(),
            reconsider_at: rng.next_u64(),
        };
        push_plan(now, d, a);
    }

    let mut push_mask = |mask: u8, winner: Option<u8>, reset: u8, committed: bool| {
        let result = fair_commit_mask(mask, winner, reset, committed);
        match (committed, winner) {
            (false, _) => cov.denied += 1,
            (true, None) => cov.missing_winner += 1,
            (true, Some(w)) if w >= MAX_GROUPS => cov.invalid_winner += 1,
            (true, Some(_)) => match reset & 7 {
                0 => cov.no_reset += 1,
                7 => cov.full_reset += 1,
                _ => cov.partial_reset += 1,
            },
        }
        let id = format!("D.mask.{seq}");
        seq += 1;
        let req = json!([
            1,
            id,
            "D.mask",
            [
                encode_u8(mask),
                encode_opt_u8(winner),
                encode_u8(reset),
                committed
            ]
        ])
        .to_string();
        sink.push(id, req, encode_u8(result));
    };

    for mask in 0..=7 {
        for reset in 0..=7 {
            for winner in [None, Some(0), Some(1), Some(2), Some(3)] {
                for committed in [false, true] {
                    push_mask(mask, winner, reset, committed);
                }
            }
        }
    }
    push_mask(u8::MAX, Some(2), u8::MAX, true);
    push_mask(u8::MAX, Some(u8::MAX), u8::MAX, true);
    for _ in 0..256 {
        let winner = match rng.next_u64() % 5 {
            0 => None,
            1 => Some(rng.next_u64() as u8),
            n => Some((n - 2) as u8),
        };
        push_mask(
            rng.next_u64() as u8,
            winner,
            rng.next_u64() as u8,
            rng.next_bool(),
        );
    }
}
