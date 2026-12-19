#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadPurpose {
    Ordinary,
    Targeted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BaseCadence {
    pub delay: u64,
    pub max_delay: u64,
    pub spread_window: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DurableDeadlineInput {
    pub persisted_next_at: i64,
    pub last_success_at: Option<i64>,
    pub backoff_failures: u32,
    pub backoff_next_at: i64,
    pub server_not_before: i64,
    pub max_ceiling_seconds: u64,
}

pub(crate) const fn sat_i64(value: u64) -> i64 {
    if value > i64::MAX as u64 {
        i64::MAX
    } else {
        value as i64
    }
}

const fn half_age_cap(max_age: u64) -> u64 {
    let half = max_age / 2;
    if half < 1 { 1 } else { half }
}

const fn min_u64(a: u64, b: u64) -> u64 {
    if a < b { a } else { b }
}

const fn min_i64(a: i64, b: i64) -> i64 {
    if a < b { a } else { b }
}

const fn max_i64(a: i64, b: i64) -> i64 {
    if a > b { a } else { b }
}

pub(crate) const fn ordinary_spread_window(poll: u64, max_age: u64, jitter: u64) -> u64 {
    let half = half_age_cap(max_age);
    let base = min_u64(poll, half);
    let quarter = max_age / 4;
    let headroom = max_age.saturating_sub(base).saturating_sub(2);
    min_u64(min_u64(jitter, quarter), headroom)
}

pub(crate) const fn base_cadence(
    poll: u64,
    max_age: u64,
    jitter: u64,
    purpose: ReadPurpose,
    raw_stagger: u64,
) -> BaseCadence {
    let half = half_age_cap(max_age);
    match purpose {
        ReadPurpose::Targeted => {
            let stagger = min_u64(raw_stagger, jitter);
            let delay = min_u64(poll.saturating_add(stagger), half);
            let max_delay = min_u64(poll.saturating_add(jitter), half);
            BaseCadence {
                delay,
                max_delay,
                spread_window: jitter,
            }
        }
        ReadPurpose::Ordinary => {
            let base = min_u64(poll, half);
            let spread_window = ordinary_spread_window(poll, max_age, jitter);
            let stagger = min_u64(raw_stagger, spread_window);
            let delay = base.saturating_add(stagger);
            let max_delay = base.saturating_add(spread_window);
            BaseCadence {
                delay,
                max_delay,
                spread_window,
            }
        }
    }
}

pub(crate) const fn clamp_durable_deadline(input: DurableDeadlineInput) -> i64 {
    let local = if input.backoff_failures > 0 {
        input.backoff_next_at
    } else {
        let ceiling = sat_i64(input.max_ceiling_seconds);
        let clamped = match input.last_success_at {
            None => input.persisted_next_at,
            Some(at) => {
                let bound = at.saturating_add(ceiling).saturating_add(1);
                min_i64(input.persisted_next_at, bound)
            }
        };
        max_i64(clamped, input.backoff_next_at)
    };
    max_i64(local, input.server_not_before)
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        DurableDeadlineInput, ReadPurpose, base_cadence, clamp_durable_deadline,
        ordinary_spread_window, sat_i64,
    };

    #[kani::proof]
    fn p_targeted_matches_half_age() {
        let poll: u64 = kani::any();
        let max_age: u64 = kani::any();
        let jitter: u64 = kani::any();
        let raw_stagger: u64 = kani::any();

        let out = base_cadence(poll, max_age, jitter, ReadPurpose::Targeted, raw_stagger);
        let half = (max_age / 2).max(1);

        assert!(out.delay <= out.max_delay);
        assert!(out.max_delay <= half);
        assert_eq!(out.spread_window, jitter);
        if raw_stagger <= jitter {
            assert_eq!(out.delay, poll.saturating_add(raw_stagger).min(half));
        }

        kani::cover!(max_age <= 1 && out.max_delay == 1);
        kani::cover!(raw_stagger <= jitter && out.delay < out.max_delay);
        kani::cover!(raw_stagger > jitter && out.delay == out.max_delay);
        kani::cover!(poll.checked_add(jitter).is_none() && out.max_delay == half);
    }

    #[kani::proof]
    fn p_ordinary_bounds_and_headroom() {
        let poll: u64 = kani::any();
        let max_age: u64 = kani::any();
        let jitter: u64 = kani::any();
        let raw_stagger: u64 = kani::any();

        let out = base_cadence(poll, max_age, jitter, ReadPurpose::Ordinary, raw_stagger);
        let half = (max_age / 2).max(1);
        let base = poll.min(half);
        let win = ordinary_spread_window(poll, max_age, jitter);

        assert_eq!(out.spread_window, win);
        assert!(out.delay >= base);
        assert!(out.delay <= out.max_delay);
        assert_eq!(out.max_delay, base.saturating_add(win));
        assert!(win <= jitter);
        assert!(win <= max_age / 4);
        if max_age >= 3 {
            assert!((out.max_delay as u128) + 2 <= max_age as u128);
        }

        kani::cover!(poll == 0 && out.delay == 0);
        kani::cover!(max_age == 2 && out.spread_window == 0);
        kani::cover!(max_age >= 3 && poll >= 1 && out.spread_window > 0 && out.delay > base);
        kani::cover!(out.delay == out.max_delay && out.spread_window > 0);
    }

    #[kani::proof]
    fn p_durable_deadline_floors_and_clamp() {
        let persisted_next_at: i64 = kani::any();
        let last_success_at: Option<i64> = if kani::any() { Some(kani::any()) } else { None };
        let backoff_failures: u32 = kani::any();
        let backoff_next_at: i64 = kani::any();
        let server_not_before: i64 = kani::any();
        let max_ceiling_seconds: u64 = kani::any();

        let out = clamp_durable_deadline(DurableDeadlineInput {
            persisted_next_at,
            last_success_at,
            backoff_failures,
            backoff_next_at,
            server_not_before,
            max_ceiling_seconds,
        });

        assert!(out >= server_not_before);
        assert!(out >= backoff_next_at);
        if backoff_failures > 0 {
            assert_eq!(out, backoff_next_at.max(server_not_before));
        } else if let Some(at) = last_success_at {
            let ceiling = sat_i64(max_ceiling_seconds);
            let bound = at.saturating_add(ceiling).saturating_add(1);
            if backoff_next_at <= bound && server_not_before <= bound {
                assert!(out <= bound);
            }
            if persisted_next_at <= bound
                && backoff_next_at <= persisted_next_at
                && server_not_before <= persisted_next_at
            {
                assert_eq!(out, persisted_next_at);
            }
        } else if backoff_next_at <= persisted_next_at && server_not_before <= persisted_next_at {
            assert_eq!(out, persisted_next_at);
        }

        kani::cover!(
            backoff_failures > 0 && out == server_not_before && server_not_before > backoff_next_at
        );
        kani::cover!(
            backoff_failures > 0 && out == backoff_next_at && backoff_next_at > server_not_before
        );
        kani::cover!(
            backoff_failures == 0
                && last_success_at.is_none()
                && backoff_next_at < persisted_next_at
                && server_not_before < persisted_next_at
                && out == persisted_next_at
        );
        kani::cover!(backoff_failures == 0 && last_success_at.is_some() && out < persisted_next_at);
        kani::cover!(
            backoff_failures == 0
                && last_success_at.is_some()
                && backoff_next_at < persisted_next_at
                && server_not_before < persisted_next_at
                && out == persisted_next_at
        );
        kani::cover!(max_ceiling_seconds > i64::MAX as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_restore_60_to_90_ordinary_spread_while_targeted_stays_60() {
        let lo = base_cadence(120, 120, 30, ReadPurpose::Ordinary, 0);
        let mid = base_cadence(120, 120, 30, ReadPurpose::Ordinary, 17);
        let hi = base_cadence(120, 120, 30, ReadPurpose::Ordinary, 30);
        assert_eq!(lo.spread_window, 30);
        assert_eq!(lo.delay, 60);
        assert_eq!(mid.delay, 77);
        assert_eq!(hi.delay, 90);
        assert_eq!(hi.max_delay, 90);

        let targeted = base_cadence(120, 120, 30, ReadPurpose::Targeted, 30);
        assert_eq!(targeted.delay, 60);
        assert_eq!(targeted.max_delay, 60);
    }

    #[test]
    fn tiny_max_age_and_extreme_bounds_stay_safe() {
        for age in [0u64, 1, 2, 3, 10] {
            let out = base_cadence(120, age, 90, ReadPurpose::Ordinary, 90);
            assert!(out.delay <= out.max_delay);
            if age >= 3 {
                assert!(out.max_delay + 2 <= age);
            }
        }
        assert_eq!(
            base_cadence(120, 10, 90, ReadPurpose::Ordinary, 90).delay,
            7
        );
        assert_eq!(base_cadence(120, 1, 90, ReadPurpose::Ordinary, 90).delay, 1);
        assert_eq!(base_cadence(0, 120, 30, ReadPurpose::Ordinary, 0).delay, 0);

        let overflow = base_cadence(
            u64::MAX,
            u64::MAX,
            u64::MAX,
            ReadPurpose::Targeted,
            u64::MAX,
        );
        assert_eq!(overflow.max_delay, u64::MAX / 2);

        let clamped_max = clamp_durable_deadline(DurableDeadlineInput {
            persisted_next_at: i64::MAX,
            last_success_at: Some(i64::MAX - 5),
            backoff_failures: 0,
            backoff_next_at: 0,
            server_not_before: 0,
            max_ceiling_seconds: u64::MAX,
        });
        assert_eq!(clamped_max, i64::MAX);

        let clamped_min = clamp_durable_deadline(DurableDeadlineInput {
            persisted_next_at: 100,
            last_success_at: Some(i64::MIN),
            backoff_failures: 0,
            backoff_next_at: i64::MIN,
            server_not_before: i64::MIN,
            max_ceiling_seconds: 10,
        });
        assert_eq!(clamped_min, i64::MIN + 11);
    }

    #[test]
    fn planted_bug_regressions_floors_and_failure_isolation() {
        // Server floor must beat a shorter healthy clamp.
        let out = clamp_durable_deadline(DurableDeadlineInput {
            persisted_next_at: 1_000,
            last_success_at: Some(1_000),
            backoff_failures: 0,
            backoff_next_at: 0,
            server_not_before: 1_500,
            max_ceiling_seconds: 60,
        });
        assert_eq!(out, 1_500);

        // Failure backoff ignores persisted schedule entirely.
        let failed = clamp_durable_deadline(DurableDeadlineInput {
            persisted_next_at: 9_999,
            last_success_at: Some(1_000),
            backoff_failures: 2,
            backoff_next_at: 1_200,
            server_not_before: 1_100,
            max_ceiling_seconds: 60,
        });
        assert_eq!(failed, 1_200);

        // Missing last_success_at preserves persisted schedule (no fabricated clamp).
        let no_success = clamp_durable_deadline(DurableDeadlineInput {
            persisted_next_at: 2_500,
            last_success_at: None,
            backoff_failures: 0,
            backoff_next_at: 0,
            server_not_before: 0,
            max_ceiling_seconds: 60,
        });
        assert_eq!(no_success, 2_500);
    }
}
