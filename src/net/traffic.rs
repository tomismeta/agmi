use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub(crate) fn json_serialized_len<T: Serialize + ?Sized>(value: &T) -> Option<usize> {
    struct ByteCount(usize);
    impl std::io::Write for ByteCount {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len());
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = ByteCount(0);
    serde_json::to_writer(&mut count, value)
        .ok()
        .map(|()| count.0)
}

pub const WINDOW_BUCKETS: usize = 60;
pub const WINDOW_15M_MINUTES: usize = 15;
pub const KIND_COUNT: usize = 14;
pub const COUNTER_COUNT: usize = 8;
pub const CLASS_COUNT: usize = 6;
pub const MAX_BACKGROUND_LIMIT: u8 = 6;
pub const MAX_REQUEST_ACTIVITY_BYTES: usize = 10 * 1024;

type BucketRing = [[[u64; COUNTER_COUNT]; KIND_COUNT]; WINDOW_BUCKETS];

const _: () = assert!(std::mem::size_of::<BucketRing>() == 53_760);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Counter {
    Logical = 0,
    Joined = 1,
    Dispatches = 2,
    Attempts = 3,
    Usable = 4,
    Changed = 5,
    Deferred = 6,
    Restricted = 7,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityRow {
    pub kind: String,
    pub logical: u64,
    pub joined: u64,
    pub dispatches: u64,
    pub attempts: u64,
    pub usable: u64,
    pub changed: u64,
    pub deferred: u64,
    pub restricted: u64,
}

impl ActivityRow {
    fn from_counts(kind: &str, c: &[u64; COUNTER_COUNT]) -> Self {
        Self {
            kind: kind.to_owned(),
            logical: c[Counter::Logical as usize],
            joined: c[Counter::Joined as usize],
            dispatches: c[Counter::Dispatches as usize],
            attempts: c[Counter::Attempts as usize],
            usable: c[Counter::Usable as usize],
            changed: c[Counter::Changed as usize],
            deferred: c[Counter::Deferred as usize],
            restricted: c[Counter::Restricted as usize],
        }
    }

    pub fn is_nonzero(&self) -> bool {
        (self.logical
            | self.joined
            | self.dispatches
            | self.attempts
            | self.usable
            | self.changed
            | self.deferred
            | self.restricted)
            != 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub seconds: u64,
    pub rows: Vec<ActivityRow>,
}

impl Window {
    pub fn has_activity(&self) -> bool {
        self.rows.iter().any(ActivityRow::is_nonzero)
    }

    pub fn totals(&self) -> WindowTotals {
        let mut out = WindowTotals {
            seconds: self.seconds,
            logical: 0,
            joined: 0,
            dispatches: 0,
            attempts: 0,
            usable: 0,
            changed: 0,
            deferred: 0,
            restricted: 0,
        };
        for row in &self.rows {
            out.logical = out.logical.saturating_add(row.logical);
            out.joined = out.joined.saturating_add(row.joined);
            out.dispatches = out.dispatches.saturating_add(row.dispatches);
            out.attempts = out.attempts.saturating_add(row.attempts);
            out.usable = out.usable.saturating_add(row.usable);
            out.changed = out.changed.saturating_add(row.changed);
            out.deferred = out.deferred.saturating_add(row.deferred);
            out.restricted = out.restricted.saturating_add(row.restricted);
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowTotals {
    pub seconds: u64,
    pub logical: u64,
    pub joined: u64,
    pub dispatches: u64,
    pub attempts: u64,
    pub usable: u64,
    pub changed: u64,
    pub deferred: u64,
    pub restricted: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PressureView {
    pub background_limit: u8,
    pub background_in_flight: u8,
    pub aggregate_open: bool,
    pub probe_in_flight: bool,
    pub next_probe_at: Option<i64>,
    pub open_classes: Vec<String>,
}

impl PressureView {
    pub fn healthy(background_in_flight: u8) -> Self {
        Self {
            background_limit: MAX_BACKGROUND_LIMIT,
            background_in_flight: background_in_flight.min(MAX_BACKGROUND_LIMIT),
            aggregate_open: false,
            probe_in_flight: false,
            next_probe_at: None,
            open_classes: Vec::new(),
        }
    }

    pub fn validate(&self, class_names: &[&str; CLASS_COUNT]) -> bool {
        if self.background_limit == 0
            || self.background_limit > MAX_BACKGROUND_LIMIT
            || self.background_in_flight > MAX_BACKGROUND_LIMIT
            || self.next_probe_at.is_some_and(|ts| ts < 0)
            || self.open_classes.len() > CLASS_COUNT
        {
            return false;
        }
        let mut prev: Option<&str> = None;
        for class in &self.open_classes {
            if !class_names.contains(&class.as_str()) {
                return false;
            }
            if let Some(p) = prev
                && class.as_str() <= p
            {
                return false;
            }
            prev = Some(class.as_str());
        }
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestrictionCounts {
    server_minimum: u64,
    malformed_retry_after: u64,
    bare_429: u64,
}

impl RestrictionCounts {
    fn total(self) -> u64 {
        self.server_minimum
            .saturating_add(self.malformed_retry_after)
            .saturating_add(self.bare_429)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RestrictionSnapshot {
    sampled_at: i64,
    started_at: i64,
    window_15m: RestrictionCounts,
    window_1h: RestrictionCounts,
}

impl RestrictionSnapshot {
    // Join only to a validated, fresh activity snapshot from the same sample.
    pub(crate) fn attach(activity: &mut serde_json::Value, raw: Option<&serde_json::Value>) {
        let Some(raw) = raw else { return };
        let Ok(split) = Self::deserialize(raw) else {
            return;
        };
        let matches = |key: &str, counts: RestrictionCounts| {
            let window = &activity[key];
            let total = window["restricted"].as_u64().or_else(|| {
                Some(window["rows"].as_array()?.iter().fold(0u64, |sum, row| {
                    sum.saturating_add(row["restricted"].as_u64().unwrap_or_default())
                }))
            });
            total == Some(counts.total())
        };
        let short = split.window_15m;
        let long = split.window_1h;
        if activity["sampled_at"] == split.sampled_at
            && activity["started_at"] == split.started_at
            && short.server_minimum <= long.server_minimum
            && short.malformed_retry_after <= long.malformed_retry_after
            && short.bare_429 <= long.bare_429
            && matches("window_15m", short)
            && matches("window_1h", long)
        {
            activity["restrictions"] = raw.clone();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestActivitySnapshot {
    pub schema: u32,
    pub scope: String,
    pub sampled_at: i64,
    pub started_at: i64,
    pub saturated: bool,
    pub window_15m: Window,
    pub window_1h: Window,
    pub pressure: PressureView,
    // Never widen the strict persisted request_activity envelope.
    #[serde(skip)]
    restrictions: Option<RestrictionSnapshot>,
}

#[allow(clippy::too_many_arguments)]
fn valid_activity_header(
    schema: u32,
    scope: &str,
    expected_scope: &str,
    sampled_at: i64,
    started_at: i64,
    w15_seconds: u64,
    w1h_seconds: u64,
    pressure: &PressureView,
    class_names: &[&str; CLASS_COUNT],
) -> bool {
    schema == 1
        && scope == expected_scope
        && sampled_at >= 0
        && started_at >= 0
        && started_at <= sampled_at
        && w15_seconds == 900
        && w1h_seconds == 3600
        && pressure.validate(class_names)
}

fn valid_reference_window(sampled_at: i64, reference_at: Option<i64>) -> bool {
    const MAX_STALE_SECONDS: i64 = 300;
    reference_at.is_none_or(|at| {
        at.saturating_sub(sampled_at) <= MAX_STALE_SECONDS && sampled_at <= at.saturating_add(60)
    })
}

impl RequestActivitySnapshot {
    pub(crate) fn write_policy(
        &self,
        policy: &mut serde_json::Map<String, serde_json::Value>,
    ) -> serde_json::Result<()> {
        policy.insert("request_activity".into(), serde_json::to_value(self)?);
        if let Some(split) = &self.restrictions {
            policy.insert("restriction_counts".into(), serde_json::to_value(split)?);
        } else {
            policy.remove("restriction_counts");
        }
        Ok(())
    }

    pub fn has_activity(&self) -> bool {
        self.window_15m.has_activity() || self.window_1h.has_activity()
    }

    pub fn validate(
        &self,
        expected_scope: &str,
        kind_names: &[&str; KIND_COUNT],
        class_names: &[&str; CLASS_COUNT],
    ) -> bool {
        if !valid_activity_header(
            self.schema,
            &self.scope,
            expected_scope,
            self.sampled_at,
            self.started_at,
            self.window_15m.seconds,
            self.window_1h.seconds,
            &self.pressure,
            class_names,
        ) {
            return false;
        }
        let valid_window = |window: &Window| -> bool {
            if window.rows.len() > KIND_COUNT {
                return false;
            }
            let mut prev_code: Option<usize> = None;
            for row in &window.rows {
                if !row.is_nonzero() {
                    return false;
                }
                let Some(code) = kind_names
                    .iter()
                    .position(|name| *name == row.kind.as_str())
                else {
                    return false;
                };
                if prev_code.is_some_and(|prev| code <= prev) {
                    return false;
                }
                prev_code = Some(code);
            }
            true
        };
        valid_window(&self.window_15m)
            && valid_window(&self.window_1h)
            && json_serialized_len(self).is_some_and(|len| len <= MAX_REQUEST_ACTIVITY_BYTES)
    }

    pub fn validate_with_reference(
        &self,
        expected_scope: &str,
        kind_names: &[&str; KIND_COUNT],
        class_names: &[&str; CLASS_COUNT],
        reference_at: Option<i64>,
    ) -> bool {
        self.validate(expected_scope, kind_names, class_names)
            && valid_reference_window(self.sampled_at, reference_at)
    }

    pub fn compact_summary(&self) -> CompactRequestActivitySnapshot {
        CompactRequestActivitySnapshot {
            schema: self.schema,
            scope: self.scope.clone(),
            sampled_at: self.sampled_at,
            started_at: self.started_at,
            saturated: self.saturated,
            window_15m: self.window_15m.totals(),
            window_1h: self.window_1h.totals(),
            pressure: self.pressure.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactRequestActivitySnapshot {
    pub schema: u32,
    pub scope: String,
    pub sampled_at: i64,
    pub started_at: i64,
    pub saturated: bool,
    pub window_15m: WindowTotals,
    pub window_1h: WindowTotals,
    pub pressure: PressureView,
}

impl CompactRequestActivitySnapshot {
    pub fn validate(&self, expected_scope: &str, class_names: &[&str; CLASS_COUNT]) -> bool {
        valid_activity_header(
            self.schema,
            &self.scope,
            expected_scope,
            self.sampled_at,
            self.started_at,
            self.window_15m.seconds,
            self.window_1h.seconds,
            &self.pressure,
            class_names,
        )
    }

    pub fn validate_with_reference(
        &self,
        expected_scope: &str,
        class_names: &[&str; CLASS_COUNT],
        reference_at: Option<i64>,
    ) -> bool {
        self.validate(expected_scope, class_names)
            && valid_reference_window(self.sampled_at, reference_at)
    }
}

fn accumulate(count: &mut u64, delta: u64) -> bool {
    let (next, overflow) = count.overflowing_add(delta);
    *count = if overflow { u64::MAX } else { next };
    overflow
}

struct TrafficState {
    generation: u64,
    revision: u64,
    started_at: i64,
    origin_instant: Instant,
    head_minute: u64,
    saturated: bool,
    buckets: Box<BucketRing>,
    restrictions: [[u64; 3]; WINDOW_BUCKETS],
}

impl TrafficState {
    fn new(started_at: i64, origin_instant: Instant) -> Self {
        Self {
            generation: 1,
            revision: 0,
            started_at: started_at.max(0),
            origin_instant,
            head_minute: 0,
            saturated: false,
            buckets: Box::new([[[0; COUNTER_COUNT]; KIND_COUNT]; WINDOW_BUCKETS]),
            restrictions: [[0; 3]; WINDOW_BUCKETS],
        }
    }

    fn rotate_to(&mut self, now_instant: Instant) {
        let current_min = now_instant
            .saturating_duration_since(self.origin_instant)
            .as_secs()
            / 60;
        let delta = current_min.saturating_sub(self.head_minute);
        if delta == 0 {
            return;
        }
        if delta >= WINDOW_BUCKETS as u64 {
            *self.buckets = [[[0; COUNTER_COUNT]; KIND_COUNT]; WINDOW_BUCKETS];
            self.restrictions.fill([0; 3]);
        } else {
            for step in 1..=delta {
                let idx = ((self.head_minute + step) % WINDOW_BUCKETS as u64) as usize;
                self.buckets[idx] = [[0; COUNTER_COUNT]; KIND_COUNT];
                self.restrictions[idx] = [0; 3];
            }
        }
        self.head_minute = current_min;
    }

    fn sum_window(
        &self,
        minutes: usize,
    ) -> ([[u64; COUNTER_COUNT]; KIND_COUNT], RestrictionCounts, bool) {
        let mut totals = [[0u64; COUNTER_COUNT]; KIND_COUNT];
        let mut restrictions = [0u64; 3];
        let mut overflowed = false;
        let span = (self.head_minute.saturating_add(1)).min(minutes as u64);
        for age in 0..span {
            let idx = ((self.head_minute - age) % WINDOW_BUCKETS as u64) as usize;
            let bucket = &self.buckets[idx];
            for (sum, count) in restrictions.iter_mut().zip(self.restrictions[idx]) {
                overflowed |= accumulate(sum, count);
            }
            for (kind, dst_kind) in totals.iter_mut().enumerate() {
                let src_kind = &bucket[kind];
                for (c, dst) in dst_kind.iter_mut().enumerate() {
                    overflowed |= accumulate(dst, src_kind[c]);
                }
            }
        }
        let [bare_429, malformed_retry_after, server_minimum] = restrictions;
        (
            totals,
            RestrictionCounts {
                server_minimum,
                malformed_retry_after,
                bare_429,
            },
            overflowed,
        )
    }
}

pub struct TrafficCounter {
    state: Mutex<TrafficState>,
}

impl TrafficCounter {
    pub fn new(started_at: i64) -> Self {
        Self::new_at(started_at, Instant::now())
    }

    pub fn new_at(started_at: i64, origin_instant: Instant) -> Self {
        Self {
            state: Mutex::new(TrafficState::new(started_at, origin_instant)),
        }
    }

    pub fn generation(&self) -> u64 {
        self.state.lock().map(|g| g.generation).unwrap_or(0)
    }

    pub fn revision(&self) -> u64 {
        self.state.lock().map(|g| g.revision).unwrap_or(0)
    }

    pub fn reset(&self, started_at: i64) -> u64 {
        self.reset_at(started_at, Instant::now())
    }

    pub fn reset_at(&self, started_at: i64, now_instant: Instant) -> u64 {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        state.generation = state.generation.saturating_add(1).max(1);
        state.revision = state.revision.saturating_add(1);
        state.started_at = started_at.max(0);
        state.origin_instant = now_instant;
        state.head_minute = 0;
        state.saturated = false;
        *state.buckets = [[[0; COUNTER_COUNT]; KIND_COUNT]; WINDOW_BUCKETS];
        state.restrictions.fill([0; 3]);
        state.generation
    }

    pub fn record(&self, generation: u64, kind: usize, counter: Counter, delta: u64) {
        self.record_at(generation, Instant::now(), kind, counter, delta);
    }

    pub fn record_at(
        &self,
        generation: u64,
        now_instant: Instant,
        kind: usize,
        counter: Counter,
        delta: u64,
    ) {
        if kind >= KIND_COUNT || delta == 0 || generation == 0 {
            return;
        }
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if state.generation != generation {
            return;
        }
        state.rotate_to(now_instant);
        let slot = (state.head_minute % WINDOW_BUCKETS as u64) as usize;
        let cell = &mut state.buckets[slot][kind][counter as usize];
        if accumulate(cell, delta) {
            state.saturated = true;
        }
        state.revision = state.revision.saturating_add(1);
    }

    pub fn snapshot(
        &self,
        sampled_at: i64,
        scope: &str,
        kind_names: &[&str; KIND_COUNT],
        pressure: PressureView,
    ) -> Option<RequestActivitySnapshot> {
        self.snapshot_at(Instant::now(), sampled_at, scope, kind_names, pressure)
    }

    pub fn snapshot_at(
        &self,
        now_instant: Instant,
        sampled_at: i64,
        scope: &str,
        kind_names: &[&str; KIND_COUNT],
        mut pressure: PressureView,
    ) -> Option<RequestActivitySnapshot> {
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        state.rotate_to(now_instant);
        let (sum_15m, window_15m, ov_15m) = state.sum_window(WINDOW_15M_MINUTES);
        let (sum_1h, window_1h, ov_1h) = state.sum_window(WINDOW_BUCKETS);
        let sampled_at = sampled_at.max(0);
        let started_at = state.started_at.min(sampled_at);
        let saturated = state.saturated || ov_15m || ov_1h;
        pressure.open_classes.sort_unstable();
        pressure.open_classes.dedup();
        let build_rows = |sums: &[[u64; COUNTER_COUNT]; KIND_COUNT]| -> Vec<ActivityRow> {
            let mut rows = Vec::new();
            for (kind, counts) in sums.iter().enumerate() {
                if counts.iter().any(|&v| v > 0) {
                    rows.push(ActivityRow::from_counts(kind_names[kind], counts));
                }
            }
            rows
        };
        Some(RequestActivitySnapshot {
            schema: 1,
            scope: scope.to_owned(),
            sampled_at,
            started_at,
            saturated,
            window_15m: Window {
                seconds: 900,
                rows: build_rows(&sum_15m),
            },
            window_1h: Window {
                seconds: 3600,
                rows: build_rows(&sum_1h),
            },
            pressure,
            restrictions: (window_1h.total() > 0).then_some(RestrictionSnapshot {
                sampled_at,
                started_at,
                window_15m,
                window_1h,
            }),
        })
    }
}

pub struct FlightActivity {
    counter: Arc<TrafficCounter>,
    generation: u64,
    kind: usize,
    dispatched: AtomicBool,
    restricted: Mutex<Option<(u64, usize)>>,
}

impl FlightActivity {
    pub fn new(counter: Arc<TrafficCounter>, generation: u64, kind: usize) -> Self {
        Self {
            counter,
            generation,
            kind,
            dispatched: AtomicBool::new(false),
            restricted: Mutex::new(None),
        }
    }

    pub fn record_dispatch_once(&self) {
        if !self.dispatched.swap(true, Ordering::Relaxed) {
            self.counter
                .record(self.generation, self.kind, Counter::Dispatches, 1);
        }
    }

    pub fn record_attempt(&self) {
        self.counter
            .record(self.generation, self.kind, Counter::Attempts, 1);
    }

    pub fn record_restricted_once(&self, server_minimum: bool, malformed: bool) {
        // Count headers immediately, including cancelled bodies. Better evidence
        // from the body reclassifies the original minute without a second sample.
        let class = match (server_minimum, malformed) {
            (true, _) => 2,
            (false, true) => 1,
            (false, false) => 0,
        };
        let Ok(mut seen) = self.restricted.lock() else {
            return;
        };
        if seen.is_some_and(|(_, prior)| prior >= class) || self.kind >= KIND_COUNT {
            return;
        }
        let Ok(mut state) = self.counter.state.lock() else {
            return;
        };
        if state.generation != self.generation {
            return;
        }
        state.rotate_to(Instant::now());
        let minute = seen.map_or(state.head_minute, |(minute, _)| minute);
        if state.head_minute - minute >= WINDOW_BUCKETS as u64 {
            return;
        }
        let slot = (minute % WINDOW_BUCKETS as u64) as usize;
        if let Some((_, prior)) = *seen {
            state.restrictions[slot][prior] -= 1;
        } else {
            let total = &mut state.buckets[slot][self.kind][Counter::Restricted as usize];
            if accumulate(total, 1) {
                state.saturated = true;
            }
        }
        if accumulate(&mut state.restrictions[slot][class], 1) {
            state.saturated = true;
        }
        state.revision = state.revision.saturating_add(1);
        *seen = Some((minute, class));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const TEST_KINDS: [&str; KIND_COUNT] = [
        "identity",
        "challenge_discovery",
        "challenge_target",
        "inventory_head",
        "inventory_page",
        "inventory_target",
        "hydration",
        "job_current",
        "job_historical",
        "receipt_current",
        "receipt_historical",
        "answer_effect",
        "grade_effect",
        "mine_effect",
    ];
    const TEST_CLASSES: [&str; CLASS_COUNT] = [
        "identity",
        "challenge",
        "inventory",
        "hydration",
        "job",
        "receipt",
    ];

    #[test]
    fn minute_window_edges_14_15_59_60_and_generation_reset() {
        let t0 = Instant::now();
        let counter = TrafficCounter::new_at(1_000, t0);
        let gen1 = counter.generation();
        counter.record_at(gen1, t0, 1, Counter::Logical, 2);
        counter.record_at(gen1, t0, 1, Counter::Joined, 1);
        counter.record_at(gen1, t0, 1, Counter::Dispatches, 1);
        counter.record_at(gen1, t0, 1, Counter::Attempts, 1);

        let snap14 = counter
            .snapshot_at(
                t0 + Duration::from_secs(14 * 60),
                1_840,
                "controller_protocol",
                &TEST_KINDS,
                PressureView::healthy(0),
            )
            .unwrap();
        assert_eq!(snap14.window_15m.rows.len(), 1);
        assert_eq!(snap14.window_15m.rows[0].logical, 2);
        assert_eq!(snap14.window_15m.rows[0].joined, 1);
        assert_eq!(snap14.window_1h.rows.len(), 1);

        let snap15 = counter
            .snapshot_at(
                t0 + Duration::from_secs(15 * 60),
                1_900,
                "controller_protocol",
                &TEST_KINDS,
                PressureView::healthy(0),
            )
            .unwrap();
        assert!(snap15.window_15m.rows.is_empty());
        assert_eq!(snap15.window_1h.rows.len(), 1);
        assert_eq!(snap15.window_1h.rows[0].logical, 2);

        let snap59 = counter
            .snapshot_at(
                t0 + Duration::from_secs(59 * 60),
                4_540,
                "controller_protocol",
                &TEST_KINDS,
                PressureView::healthy(0),
            )
            .unwrap();
        assert!(snap59.window_15m.rows.is_empty());
        assert_eq!(snap59.window_1h.rows.len(), 1);

        let snap60 = counter
            .snapshot_at(
                t0 + Duration::from_secs(60 * 60),
                4_600,
                "controller_protocol",
                &TEST_KINDS,
                PressureView::healthy(0),
            )
            .unwrap();
        assert!(snap60.window_15m.rows.is_empty());
        assert!(snap60.window_1h.rows.is_empty());

        let gen2 = counter.reset_at(5_000, t0 + Duration::from_secs(61 * 60));
        assert_ne!(gen1, gen2);
        counter.record_at(
            gen1,
            t0 + Duration::from_secs(61 * 60),
            1,
            Counter::Logical,
            9,
        );
        let after_stale = counter
            .snapshot_at(
                t0 + Duration::from_secs(61 * 60),
                5_000,
                "controller_protocol",
                &TEST_KINDS,
                PressureView::healthy(0),
            )
            .unwrap();
        assert!(after_stale.window_1h.rows.is_empty());
    }

    #[test]
    fn body_upgrades_original_restriction_minute_without_recounting_or_crossing_reset() {
        let start = Instant::now();
        let counter = Arc::new(TrafficCounter::new_at(0, start));
        let flight = FlightActivity::new(Arc::clone(&counter), counter.generation(), 0);
        let sample = |minute: u64| {
            counter
                .snapshot_at(
                    start + Duration::from_secs(minute * 60),
                    (minute * 60) as i64,
                    "controller_protocol",
                    &TEST_KINDS,
                    PressureView::healthy(0),
                )
                .unwrap()
        };
        flight.record_restricted_once(false, false);
        assert_eq!(sample(1).restrictions.unwrap().window_15m.bare_429, 1);
        flight.record_restricted_once(false, true);
        flight.record_restricted_once(true, true);
        flight.record_restricted_once(false, true);
        let snap = sample(15);
        let split = snap.restrictions.unwrap();
        assert_eq!(split.window_15m.total(), 0);
        assert_eq!(split.window_1h.total(), 1);
        assert_eq!(split.window_1h.server_minimum, 1);
        assert_eq!(snap.window_1h.totals().restricted, 1);
        assert!(sample(60).restrictions.is_none());
        let stale = FlightActivity::new(Arc::clone(&counter), counter.generation(), 0);
        stale.record_restricted_once(false, true);
        counter.reset_at(3600, start + Duration::from_secs(3600));
        stale.record_restricted_once(true, false);
        assert!(sample(61).restrictions.is_none());
    }

    #[test]
    fn worst_case_saturated_snapshot_fits_under_10_kib_and_validates() {
        let t0 = Instant::now();
        let counter = TrafficCounter::new_at(i64::MAX, t0);
        let generation = counter.generation();
        for kind in 0..KIND_COUNT {
            for c in [
                Counter::Logical,
                Counter::Joined,
                Counter::Dispatches,
                Counter::Attempts,
                Counter::Usable,
                Counter::Changed,
                Counter::Deferred,
                Counter::Restricted,
            ] {
                counter.record_at(generation, t0, kind, c, u64::MAX);
                counter.record_at(generation, t0, kind, c, 1);
            }
        }
        let snap = counter
            .snapshot_at(
                t0,
                i64::MAX,
                "controller_protocol",
                &TEST_KINDS,
                PressureView {
                    background_limit: MAX_BACKGROUND_LIMIT,
                    background_in_flight: MAX_BACKGROUND_LIMIT,
                    aggregate_open: true,
                    probe_in_flight: true,
                    next_probe_at: Some(i64::MAX),
                    open_classes: TEST_CLASSES.iter().map(|s| (*s).to_owned()).collect(),
                },
            )
            .unwrap();
        assert!(snap.saturated);
        assert!(snap.validate("controller_protocol", &TEST_KINDS, &TEST_CLASSES));
        let json = serde_json::to_vec(&snap).unwrap();
        assert!(
            json.len() <= MAX_REQUEST_ACTIVITY_BYTES,
            "worst-case bytes={} exceeded cap={}",
            json.len(),
            MAX_REQUEST_ACTIVITY_BYTES
        );
        assert_eq!(json.len(), 8_249);
        let compact = snap.compact_summary();
        assert!(compact.validate("controller_protocol", &TEST_CLASSES));
        let compact_json = serde_json::to_vec(&compact).unwrap();
        assert!(
            compact_json.len() <= 1_024,
            "worst-case saturated compact={} B",
            compact_json.len()
        );
        let typical = TrafficCounter::new_at(1_000, t0);
        typical.record_at(typical.generation(), t0, 1, Counter::Logical, 12);
        let typical_compact = typical
            .snapshot_at(
                t0,
                1_200,
                "controller_protocol",
                &TEST_KINDS,
                PressureView::healthy(1),
            )
            .unwrap()
            .compact_summary();
        let typical_bytes = serde_json::to_vec(&typical_compact).unwrap();
        assert!(
            typical_bytes.len() <= 512,
            "typical compact={} B",
            typical_bytes.len()
        );
    }

    #[test]
    fn strict_validator_rejects_malformed_stale_unsorted_and_overcap_snapshots() {
        let t0 = Instant::now();
        let counter = TrafficCounter::new_at(1_000, t0);
        let generation = counter.generation();
        counter.record_at(generation, t0, 1, Counter::Logical, 1);
        let base = counter
            .snapshot_at(
                t0,
                1_200,
                "controller_protocol",
                &TEST_KINDS,
                PressureView::healthy(0),
            )
            .unwrap();
        assert!(base.validate_with_reference(
            "controller_protocol",
            &TEST_KINDS,
            &TEST_CLASSES,
            Some(1_500)
        ));
        assert!(!base.validate_with_reference(
            "controller_protocol",
            &TEST_KINDS,
            &TEST_CLASSES,
            Some(1_501)
        ));
        assert!(!base.validate_with_reference(
            "controller_protocol",
            &TEST_KINDS,
            &TEST_CLASSES,
            Some(1_139)
        ));
        let mut bad = base.clone();
        bad.scope = "other".into();
        assert!(!bad.validate("controller_protocol", &TEST_KINDS, &TEST_CLASSES));
        let mut bad = base.clone();
        bad.schema = 2;
        assert!(!bad.validate("controller_protocol", &TEST_KINDS, &TEST_CLASSES));
        let mut bad = base.clone();
        bad.started_at = bad.sampled_at + 1;
        assert!(!bad.validate("controller_protocol", &TEST_KINDS, &TEST_CLASSES));
        let mut bad = base.clone();
        bad.window_15m.rows[0].logical = 0;
        assert!(!bad.validate("controller_protocol", &TEST_KINDS, &TEST_CLASSES));
        let mut bad = base.clone();
        bad.window_15m.rows[0].kind = "unknown_kind".into();
        assert!(!bad.validate("controller_protocol", &TEST_KINDS, &TEST_CLASSES));
        let mut bad = base.clone();
        let mut row0 = bad.window_15m.rows[0].clone();
        row0.kind = "identity".into();
        bad.window_15m.rows.push(row0);
        assert!(!bad.validate("controller_protocol", &TEST_KINDS, &TEST_CLASSES));
        let mut bad = base.clone();
        bad.pressure.background_limit = MAX_BACKGROUND_LIMIT + 1;
        assert!(!bad.validate("controller_protocol", &TEST_KINDS, &TEST_CLASSES));
        let mut bad = base.clone();
        bad.pressure.background_in_flight = bad.pressure.background_limit + 1;
        assert!(!bad.validate("controller_protocol", &TEST_KINDS, &TEST_CLASSES));
        let mut bad = base.clone();
        bad.pressure.open_classes = vec!["job".into(), "challenge".into()];
        assert!(!bad.validate("controller_protocol", &TEST_KINDS, &TEST_CLASSES));
        let mut raw = serde_json::to_value(&base).unwrap();
        raw["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<RequestActivitySnapshot>(raw).is_err());
    }

    #[test]
    fn poisoned_mutex_fails_open_without_panicking() {
        let counter = Arc::new(TrafficCounter::new(100));
        let generation = counter.generation();
        let poisoned = Arc::clone(&counter);
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.state.lock().unwrap();
            panic!("intentional poison");
        })
        .join();
        counter.record(generation, 0, Counter::Logical, 1);
        assert_eq!(counter.generation(), 0);
        assert!(
            counter
                .snapshot(
                    100,
                    "controller_protocol",
                    &TEST_KINDS,
                    PressureView::healthy(0),
                )
                .is_none()
        );
    }
}
