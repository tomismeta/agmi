use crate::decision::update_policy::{
    Cache as UCache, Comparison as UComparison, Merge as UMerge, Notice as UNotice,
    Order as UOrder, Probe as UProbe, Scope as UScope, Status as UStatus, Version as UVersion,
    notice as u_notice, order as u_order,
};
use crate::{Rng, VectorSink, encode_i64, encode_opt_i64, encode_opt_u64, encode_u64};
use serde_json::{Value, json};
use std::collections::HashSet;

fn u_version_ord(v: UVersion) -> usize {
    match v {
        UVersion::Older => 0,
        UVersion::Equal => 1,
        UVersion::Newer => 2,
    }
}

fn u_status_ord(s: UStatus) -> usize {
    match s {
        UStatus::Ahead => 0,
        UStatus::Behind => 1,
        UStatus::Other => 2,
    }
}

fn u_merge_ord(m: UMerge) -> usize {
    match m {
        UMerge::Invalid => 0,
        UMerge::Installed => 1,
        UMerge::Published => 2,
        UMerge::Other => 3,
    }
}

fn u_order_ord(o: UOrder) -> usize {
    match o {
        UOrder::Unsupported => 0,
        UOrder::Identical => 1,
        UOrder::InstalledNewer => 2,
        UOrder::Dirty => 3,
        UOrder::Unreleased => 4,
        UOrder::Rebuilt => 5,
        UOrder::VersionConflict => 6,
        UOrder::Compare => 7,
        UOrder::BadBinding => 8,
        UOrder::Unverified => 9,
        UOrder::InstalledAhead => 10,
        UOrder::Available => 11,
    }
}

fn u_scope_ord(s: UScope) -> usize {
    match s {
        UScope::OtherPins => 0,
        UScope::ActiveDifferent => 1,
        UScope::ActiveExact => 2,
    }
}

fn u_notice_ord(n: UNotice) -> usize {
    match n {
        UNotice::Hidden => 0,
        UNotice::Stale => 1,
        UNotice::Current => 2,
        UNotice::Available => 3,
    }
}

fn encode_u_probe(p: UProbe) -> Value {
    json!([
        encode_u64(p.protocol),
        [u_version_ord(p.version)],
        p.same_digest,
        p.dirty,
        p.prerelease,
        p.metadata,
        p.same_commit
    ])
}

fn encode_u_comparison(c: UComparison) -> Value {
    json!([
        c.url_exact,
        c.base_exact,
        [u_status_ord(c.status)],
        [u_merge_ord(c.merge)],
        encode_opt_u64(c.ahead_by),
        encode_opt_u64(c.behind_by)
    ])
}

fn encode_u_opt_comparison(c: Option<UComparison>) -> Value {
    match c {
        None => json!([]),
        Some(cmp) => json!([encode_u_comparison(cmp)]),
    }
}

fn encode_u_order(o: UOrder) -> Value {
    json!([u_order_ord(o)])
}

fn encode_u_cache(c: &UCache) -> Value {
    json!([
        [u_scope_ord(c.scope)],
        c.attempt_active,
        c.selected_digest,
        c.success,
        c.available,
        encode_i64(c.checked),
        encode_opt_i64(c.finished),
        encode_i64(c.due),
        encode_i64(c.at)
    ])
}

fn encode_u_notice(n: UNotice) -> Value {
    json!([u_notice_ord(n)])
}

fn invalidate_u_probe_dim(mut p: UProbe, dim: usize) -> UProbe {
    match dim {
        0 => p.protocol = if p.protocol == 1 { 2 } else { 1 },
        1 => {
            p.version = match p.version {
                UVersion::Newer => UVersion::Equal,
                UVersion::Equal | UVersion::Older => UVersion::Newer,
            }
        }
        2 => p.same_digest = !p.same_digest,
        3 => p.dirty = !p.dirty,
        4 => p.prerelease = !p.prerelease,
        5 => p.metadata = !p.metadata,
        _ => p.same_commit = !p.same_commit,
    }
    p
}

fn invalidate_u_order_dim(
    mut p: UProbe,
    mut cmp: UComparison,
    dim: usize,
) -> (UProbe, UComparison) {
    match dim {
        0..=6 => p = invalidate_u_probe_dim(p, dim),
        7 => cmp.url_exact = !cmp.url_exact,
        8 => cmp.base_exact = !cmp.base_exact,
        9 => {
            cmp.status = match cmp.status {
                UStatus::Ahead | UStatus::Behind => UStatus::Other,
                UStatus::Other => UStatus::Ahead,
            }
        }
        10 => {
            cmp.merge = match cmp.merge {
                UMerge::Installed | UMerge::Published => UMerge::Other,
                UMerge::Other | UMerge::Invalid => UMerge::Invalid,
            }
        }
        11 => {
            cmp.ahead_by = if cmp.ahead_by == Some(0) {
                Some(1)
            } else {
                Some(0)
            }
        }
        _ => {
            cmp.behind_by = if cmp.behind_by == Some(0) {
                Some(1)
            } else {
                Some(0)
            }
        }
    }
    (p, cmp)
}

#[derive(Default)]
pub(crate) struct Coverage {
    u_order_outcomes: [usize; 12],
    u_order_precedence: HashSet<&'static str>,
    u_order_wide: usize,
    u_notice_outcomes: [usize; 4],
    u_notice_branches: HashSet<&'static str>,
    u_notice_wide: usize,
}

impl Coverage {
    fn record_u_order(&mut self, p: UProbe, c: Option<UComparison>, res: UOrder) {
        self.u_order_outcomes[u_order_ord(res)] += 1;
        match res {
            UOrder::Unsupported => {
                if p.same_digest {
                    self.u_order_precedence.insert("unsupported_with_digest");
                } else {
                    self.u_order_precedence.insert("unsupported_no_digest");
                }
            }
            UOrder::Identical => {
                if p.version == UVersion::Older {
                    self.u_order_precedence.insert("identical_over_older");
                }
            }
            UOrder::InstalledNewer => {
                if p.dirty {
                    self.u_order_precedence.insert("installed_newer_over_dirty");
                }
            }
            UOrder::Dirty => {
                if p.prerelease || p.metadata {
                    self.u_order_precedence.insert("dirty_over_unreleased");
                }
            }
            UOrder::Unreleased => {
                if p.prerelease && !p.metadata {
                    self.u_order_precedence.insert("unreleased_prerelease");
                } else if !p.prerelease && p.metadata {
                    self.u_order_precedence.insert("unreleased_metadata");
                }
            }
            UOrder::Rebuilt => {
                if p.version == UVersion::Equal {
                    self.u_order_precedence.insert("rebuilt_over_equal");
                } else if p.version == UVersion::Newer {
                    self.u_order_precedence.insert("rebuilt_newer");
                }
            }
            UOrder::VersionConflict => {
                self.u_order_precedence.insert("version_conflict");
            }
            UOrder::Compare => {
                self.u_order_precedence.insert("compare");
            }
            UOrder::BadBinding => {
                if let Some(cmp) = c {
                    if !cmp.url_exact {
                        self.u_order_precedence.insert("bad_binding_url");
                    } else if !cmp.base_exact {
                        self.u_order_precedence.insert("bad_binding_base");
                    } else if cmp.merge == UMerge::Invalid {
                        self.u_order_precedence.insert("bad_binding_merge");
                    }
                }
            }
            UOrder::Unverified => {
                if let Some(cmp) = c {
                    match cmp.status {
                        UStatus::Ahead => {
                            self.u_order_precedence.insert("unverified_ahead_conflict");
                        }
                        UStatus::Behind => {
                            self.u_order_precedence.insert("unverified_behind_conflict");
                        }
                        UStatus::Other => {
                            self.u_order_precedence.insert("unverified_other_status");
                        }
                    }
                }
            }
            UOrder::InstalledAhead => {
                self.u_order_precedence.insert("installed_ahead");
            }
            UOrder::Available => {
                self.u_order_precedence.insert("available");
            }
        }
    }

    fn record_u_notice(&mut self, c: &UCache, res: UNotice) {
        self.u_notice_outcomes[u_notice_ord(res)] += 1;
        match res {
            UNotice::Hidden => match c.scope {
                UScope::OtherPins => {
                    if c.selected_digest {
                        self.u_notice_branches.insert("hidden_other_pins_digest");
                    } else {
                        self.u_notice_branches.insert("hidden_other_pins_plain");
                    }
                }
                UScope::ActiveDifferent => {
                    self.u_notice_branches.insert("hidden_active_different");
                }
                UScope::ActiveExact => unreachable!(),
            },
            UNotice::Stale => {
                if !c.attempt_active {
                    self.u_notice_branches.insert("stale_inactive_attempt");
                } else if !c.success {
                    self.u_notice_branches.insert("stale_failed");
                } else if c.finished.is_none() {
                    self.u_notice_branches.insert("stale_missing_finish");
                } else if c.checked <= 0 {
                    self.u_notice_branches.insert("stale_checked_nonpos");
                } else if let Some(f) = c.finished {
                    if f < c.checked {
                        self.u_notice_branches.insert("stale_finish_before_checked");
                    } else if f > c.at {
                        self.u_notice_branches.insert("stale_future_finish");
                    } else if c.at == c.due {
                        self.u_notice_branches.insert("stale_due_exact");
                    } else if c.at > c.due {
                        self.u_notice_branches.insert("stale_due_past");
                    }
                }
            }
            UNotice::Current => {
                if c.scope == UScope::ActiveDifferent && c.selected_digest {
                    self.u_notice_branches
                        .insert("current_active_different_digest");
                } else if c.scope == UScope::ActiveExact && c.selected_digest {
                    self.u_notice_branches.insert("current_active_exact_digest");
                } else if c.scope == UScope::ActiveExact && !c.selected_digest && !c.available {
                    self.u_notice_branches
                        .insert("current_active_exact_not_available");
                }
            }
            UNotice::Available => {
                if c.scope == UScope::ActiveExact && !c.selected_digest && c.available {
                    self.u_notice_branches.insert("available_active_exact");
                }
            }
        }
    }

    pub(crate) fn assert_complete(&self) {
        for (i, &cnt) in self.u_order_outcomes.iter().enumerate() {
            assert!(cnt > 0, "U.order missing Order ordinal {i}");
        }
        for key in [
            "unsupported_with_digest",
            "unsupported_no_digest",
            "identical_over_older",
            "installed_newer_over_dirty",
            "dirty_over_unreleased",
            "unreleased_prerelease",
            "unreleased_metadata",
            "rebuilt_over_equal",
            "rebuilt_newer",
            "version_conflict",
            "compare",
            "bad_binding_url",
            "bad_binding_base",
            "bad_binding_merge",
            "available",
            "installed_ahead",
            "unverified_ahead_conflict",
            "unverified_behind_conflict",
            "unverified_other_status",
        ] {
            assert!(
                self.u_order_precedence.contains(key),
                "U.order missing precedence branch {key}"
            );
        }
        assert!(self.u_order_wide >= 4096);
        for (i, &cnt) in self.u_notice_outcomes.iter().enumerate() {
            assert!(cnt > 0, "U.notice missing Notice ordinal {i}");
        }
        for key in [
            "hidden_other_pins_digest",
            "hidden_other_pins_plain",
            "hidden_active_different",
            "stale_inactive_attempt",
            "stale_failed",
            "stale_missing_finish",
            "stale_checked_nonpos",
            "stale_finish_before_checked",
            "stale_future_finish",
            "stale_due_exact",
            "stale_due_past",
            "current_active_different_digest",
            "current_active_exact_digest",
            "current_active_exact_not_available",
            "available_active_exact",
        ] {
            assert!(
                self.u_notice_branches.contains(key),
                "U.notice missing branch {key}"
            );
        }
        assert!(self.u_notice_wide >= 4096);
    }

    pub(crate) fn total(&self) -> usize {
        self.u_order_outcomes.iter().sum::<usize>() + self.u_notice_outcomes.iter().sum::<usize>()
    }
}

pub(crate) fn push_vectors(sink: &mut VectorSink, cov: &mut Coverage) {
    let u_eligible = UProbe {
        protocol: 1,
        version: UVersion::Newer,
        same_digest: false,
        dirty: false,
        prerelease: false,
        metadata: false,
        same_commit: false,
    };
    let u_valid_forward = UComparison {
        url_exact: true,
        base_exact: true,
        status: UStatus::Ahead,
        merge: UMerge::Installed,
        ahead_by: Some(1),
        behind_by: Some(0),
    };
    let u_valid_inverse = UComparison {
        url_exact: true,
        base_exact: true,
        status: UStatus::Behind,
        merge: UMerge::Published,
        ahead_by: Some(0),
        behind_by: Some(1),
    };
    let mut u_order_cases: Vec<(UProbe, Option<UComparison>)> = Vec::new();
    for protocol in [0u64, 1, 2, u64::MAX] {
        for version in [UVersion::Older, UVersion::Equal, UVersion::Newer] {
            for mask in 0u8..32 {
                let p = UProbe {
                    protocol,
                    version,
                    same_digest: (mask & 1) != 0,
                    dirty: (mask & 2) != 0,
                    prerelease: (mask & 4) != 0,
                    metadata: (mask & 8) != 0,
                    same_commit: (mask & 16) != 0,
                };
                u_order_cases.push((p, None));
                u_order_cases.push((p, Some(u_valid_forward)));
            }
        }
    }
    let opt_u64_classes = [None, Some(0), Some(1), Some(u64::MAX)];
    for url_exact in [false, true] {
        for base_exact in [false, true] {
            for status in [UStatus::Ahead, UStatus::Behind, UStatus::Other] {
                for merge in [
                    UMerge::Invalid,
                    UMerge::Installed,
                    UMerge::Published,
                    UMerge::Other,
                ] {
                    for ahead_by in opt_u64_classes {
                        for behind_by in opt_u64_classes {
                            let cmp = UComparison {
                                url_exact,
                                base_exact,
                                status,
                                merge,
                                ahead_by,
                                behind_by,
                            };
                            u_order_cases.push((u_eligible, Some(cmp)));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(u_order(u_eligible, None), UOrder::Compare);
    assert_eq!(
        u_order(u_eligible, Some(u_valid_forward)),
        UOrder::Available
    );
    assert_eq!(
        u_order(u_eligible, Some(u_valid_inverse)),
        UOrder::InstalledAhead
    );
    for (witness_cmp, expected_order) in [
        (u_valid_forward, UOrder::Available),
        (u_valid_inverse, UOrder::InstalledAhead),
    ] {
        for d1 in 0..13usize {
            let (p1, c1) = invalidate_u_order_dim(u_eligible, witness_cmp, d1);
            assert_ne!(u_order(p1, Some(c1)), expected_order);
            u_order_cases.push((p1, Some(c1)));
            for d2 in (d1 + 1)..13usize {
                let (p2, c2) = invalidate_u_order_dim(p1, c1, d2);
                assert_ne!(u_order(p2, Some(c2)), expected_order);
                u_order_cases.push((p2, Some(c2)));
            }
        }
    }
    for d1 in 0..7usize {
        let p1 = invalidate_u_probe_dim(u_eligible, d1);
        assert_ne!(u_order(p1, None), UOrder::Compare);
        u_order_cases.push((p1, None));
        for d2 in (d1 + 1)..7usize {
            let p2 = invalidate_u_probe_dim(p1, d2);
            assert_ne!(u_order(p2, None), UOrder::Compare);
            u_order_cases.push((p2, None));
        }
    }
    let u_canonical_orders = [
        (
            UProbe {
                protocol: 0,
                same_digest: true,
                ..u_eligible
            },
            Some(u_valid_forward),
            UOrder::Unsupported,
        ),
        (
            UProbe {
                version: UVersion::Equal,
                ..u_eligible
            },
            Some(u_valid_forward),
            UOrder::VersionConflict,
        ),
        (
            UProbe {
                same_commit: true,
                ..u_eligible
            },
            Some(u_valid_forward),
            UOrder::Rebuilt,
        ),
        (
            u_eligible,
            Some(UComparison {
                ahead_by: Some(1),
                ..u_valid_inverse
            }),
            UOrder::Unverified,
        ),
    ];
    for (p, c, expected) in u_canonical_orders {
        assert_eq!(u_order(p, c), expected);
        u_order_cases.push((p, c));
    }
    let mut u_rng = Rng::new(0x5a17d1ff);
    let u_versions = [UVersion::Older, UVersion::Equal, UVersion::Newer];
    let u_statuses = [UStatus::Ahead, UStatus::Behind, UStatus::Other];
    let u_merges = [
        UMerge::Invalid,
        UMerge::Installed,
        UMerge::Published,
        UMerge::Other,
    ];
    let pick_u_opt_u64 = |rng: &mut Rng| -> Option<u64> {
        match rng.next_u64() % 7 {
            0 => None,
            1 => Some(0),
            2 => Some(1),
            3 => Some(u64::MAX - 1),
            4 => Some(u64::MAX),
            5 => Some((rng.next_u64() % 1024) + 1),
            _ => Some(rng.next_u64()),
        }
    };
    for idx in 0..4096usize {
        let p = if idx.is_multiple_of(2) {
            u_eligible
        } else {
            let protocol = match u_rng.next_u64() % 6 {
                0 => 0,
                1..=2 => 1,
                3 => 2,
                4 => u64::MAX,
                _ => u_rng.next_u64(),
            };
            UProbe {
                protocol,
                version: u_versions[(u_rng.next_u64() as usize) % 3],
                same_digest: u_rng.next_bool(),
                dirty: u_rng.next_bool(),
                prerelease: u_rng.next_bool(),
                metadata: u_rng.next_bool(),
                same_commit: u_rng.next_bool(),
            }
        };
        let c = if u_rng.next_u64().is_multiple_of(8) {
            None
        } else {
            Some(UComparison {
                url_exact: u_rng.next_bool(),
                base_exact: u_rng.next_bool(),
                status: u_statuses[(u_rng.next_u64() as usize) % 3],
                merge: u_merges[(u_rng.next_u64() as usize) % 4],
                ahead_by: pick_u_opt_u64(&mut u_rng),
                behind_by: pick_u_opt_u64(&mut u_rng),
            })
        };
        cov.u_order_wide += 1;
        u_order_cases.push((p, c));
    }
    let mut uo_seq = 0usize;
    for (p, c) in u_order_cases {
        uo_seq += 1;
        let id = format!("u.order.{uo_seq}");
        let res = u_order(p, c);
        cov.record_u_order(p, c, res);
        let req = json!([
            1,
            id,
            "U.order",
            [encode_u_probe(p), encode_u_opt_comparison(c)]
        ])
        .to_string();
        sink.push(id, req, encode_u_order(res));
    }

    let u_chronologies: [(i64, Option<i64>, i64, i64); 23] = [
        (100, Some(150), 300, 200),
        (100, Some(100), 101, 100),
        (1, Some(1), 2, 1),
        (1, Some(1), i64::MAX, i64::MAX - 1),
        (i64::MAX - 2, Some(i64::MAX - 1), i64::MAX, i64::MAX - 1),
        (100, None, 300, 200),
        (0, Some(150), 300, 200),
        (0, Some(0), 300, 200),
        (-1, Some(150), 300, 200),
        (-100, Some(-50), 10, -10),
        (250, Some(250), 300, 200),
        (250, Some(150), 300, 200),
        (150, Some(100), 300, 200),
        (100, Some(250), 300, 200),
        (100, Some(350), 300, 200),
        (100, Some(150), 200, 200),
        (100, Some(150), 200, 201),
        (i64::MIN, Some(i64::MIN), i64::MAX, 0),
        (1, Some(1), i64::MAX, i64::MAX),
        (1, Some(1), i64::MIN, 1),
        (1, Some(i64::MIN), i64::MAX, 2),
        (1, Some(i64::MAX), i64::MAX, 2),
        (1, Some(1), i64::MAX, i64::MIN),
    ];
    let u_scopes = [
        UScope::OtherPins,
        UScope::ActiveDifferent,
        UScope::ActiveExact,
    ];
    let mut u_notice_cases: Vec<UCache> = Vec::new();
    for scope in u_scopes {
        for mask in 0u8..16 {
            let attempt_active = (mask & 1) != 0;
            let selected_digest = (mask & 2) != 0;
            let success = (mask & 4) != 0;
            let available = (mask & 8) != 0;
            for &(checked, finished, due, at) in &u_chronologies {
                u_notice_cases.push(UCache {
                    scope,
                    attempt_active,
                    selected_digest,
                    success,
                    available,
                    checked,
                    finished,
                    due,
                    at,
                });
            }
        }
    }
    let pick_u_i64 = |rng: &mut Rng| -> i64 {
        match rng.next_u64() % 9 {
            0 => i64::MIN,
            1 => i64::MIN + 1,
            2 => -1,
            3 => 0,
            4 => 1,
            5 => i64::MAX - 1,
            6 => i64::MAX,
            7 => (rng.next_u64() % 1_000_000) as i64,
            _ => rng.next_u64() as i64,
        }
    };
    for idx in 0..4096usize {
        let c = if idx.is_multiple_of(2) {
            let checked = ((u_rng.next_u64() % 1_000_000) + 1) as i64;
            let f_delta = (u_rng.next_u64() % 1_000) as i64;
            let finished = checked + f_delta;
            let at_delta = (u_rng.next_u64() % 1_000) as i64;
            let at = finished + at_delta;
            let due = match u_rng.next_u64() % 4 {
                0 => at,
                1 => at - 1,
                2 => at + 1,
                _ => at + ((u_rng.next_u64() % 10_000) + 1) as i64,
            };
            UCache {
                scope: u_scopes[(u_rng.next_u64() as usize) % 3],
                attempt_active: !u_rng.next_u64().is_multiple_of(5),
                selected_digest: u_rng.next_bool(),
                success: !u_rng.next_u64().is_multiple_of(5),
                available: u_rng.next_bool(),
                checked,
                finished: if u_rng.next_u64().is_multiple_of(8) {
                    None
                } else {
                    Some(finished)
                },
                due,
                at,
            }
        } else {
            UCache {
                scope: u_scopes[(u_rng.next_u64() as usize) % 3],
                attempt_active: u_rng.next_bool(),
                selected_digest: u_rng.next_bool(),
                success: u_rng.next_bool(),
                available: u_rng.next_bool(),
                checked: pick_u_i64(&mut u_rng),
                finished: if u_rng.next_u64().is_multiple_of(5) {
                    None
                } else {
                    Some(pick_u_i64(&mut u_rng))
                },
                due: pick_u_i64(&mut u_rng),
                at: pick_u_i64(&mut u_rng),
            }
        };
        cov.u_notice_wide += 1;
        u_notice_cases.push(c);
    }
    let mut un_seq = 0usize;
    for c in u_notice_cases {
        un_seq += 1;
        let id = format!("u.notice.{un_seq}");
        let res = u_notice(&c);
        cov.record_u_notice(&c, res);
        let req = json!([1, id, "U.notice", [encode_u_cache(&c)]]).to_string();
        sink.push(id, req, encode_u_notice(res));
    }
}
