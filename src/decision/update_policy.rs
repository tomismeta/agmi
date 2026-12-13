#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Version {
    Older,
    Equal,
    Newer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Probe {
    pub protocol: u64,
    pub version: Version,
    pub same_digest: bool,
    pub dirty: bool,
    pub prerelease: bool,
    pub metadata: bool,
    pub same_commit: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Ahead,
    Behind,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Merge {
    Invalid,
    Installed,
    Published,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Comparison {
    pub url_exact: bool,
    pub base_exact: bool,
    pub status: Status,
    pub merge: Merge,
    pub ahead_by: Option<u64>,
    pub behind_by: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Order {
    Unsupported,
    Identical,
    InstalledNewer,
    Dirty,
    Unreleased,
    Rebuilt,
    VersionConflict,
    Compare,
    BadBinding,
    Unverified,
    InstalledAhead,
    Available,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    OtherPins,
    ActiveDifferent,
    ActiveExact,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cache {
    pub scope: Scope,
    pub attempt_active: bool,
    pub selected_digest: bool,
    pub success: bool,
    pub available: bool,
    pub checked: i64,
    pub finished: Option<i64>,
    pub due: i64,
    pub at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Notice {
    Hidden,
    Stale,
    Current,
    Available,
}

pub(crate) fn order(p: Probe, c: Option<Comparison>) -> Order {
    if p.protocol != 1 {
        return Order::Unsupported;
    }
    if p.same_digest {
        return Order::Identical;
    }
    if p.version == Version::Older {
        return Order::InstalledNewer;
    }
    if p.dirty {
        return Order::Dirty;
    }
    if p.prerelease || p.metadata {
        return Order::Unreleased;
    }
    if p.same_commit {
        return Order::Rebuilt;
    }
    if p.version == Version::Equal {
        return Order::VersionConflict;
    }
    let Some(cmp) = c else {
        return Order::Compare;
    };
    if !cmp.url_exact || !cmp.base_exact || cmp.merge == Merge::Invalid {
        return Order::BadBinding;
    }
    if cmp.status == Status::Ahead
        && cmp.merge == Merge::Installed
        && cmp.ahead_by.is_some_and(|n| n > 0)
        && cmp.behind_by == Some(0)
    {
        return Order::Available;
    }
    if cmp.status == Status::Behind
        && cmp.merge == Merge::Published
        && cmp.ahead_by == Some(0)
        && cmp.behind_by.is_some_and(|n| n > 0)
    {
        return Order::InstalledAhead;
    }
    Order::Unverified
}

pub(crate) fn notice(c: &Cache) -> Notice {
    match c.scope {
        Scope::OtherPins => return Notice::Hidden,
        Scope::ActiveDifferent if !c.selected_digest => return Notice::Hidden,
        Scope::ActiveDifferent | Scope::ActiveExact => {}
    }
    let fresh = c.attempt_active
        && c.success
        && c.checked > 0
        && c.finished
            .is_some_and(|f| c.checked <= f && f <= c.at && c.at < c.due);
    if !fresh {
        return Notice::Stale;
    }
    if !c.selected_digest && c.available {
        Notice::Available
    } else {
        Notice::Current
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        Cache, Comparison, Merge, Notice, Order, Probe, Scope, Status, Version, notice, order,
    };

    fn any_version() -> Version {
        let v: u8 = kani::any();
        kani::assume(v < 3);
        match v {
            0 => Version::Older,
            1 => Version::Equal,
            _ => Version::Newer,
        }
    }

    fn any_probe() -> Probe {
        Probe {
            protocol: kani::any(),
            version: any_version(),
            same_digest: kani::any(),
            dirty: kani::any(),
            prerelease: kani::any(),
            metadata: kani::any(),
            same_commit: kani::any(),
        }
    }

    fn any_status() -> Status {
        let v: u8 = kani::any();
        kani::assume(v < 3);
        match v {
            0 => Status::Ahead,
            1 => Status::Behind,
            _ => Status::Other,
        }
    }

    fn any_merge() -> Merge {
        let v: u8 = kani::any();
        kani::assume(v < 4);
        match v {
            0 => Merge::Invalid,
            1 => Merge::Installed,
            2 => Merge::Published,
            _ => Merge::Other,
        }
    }

    fn any_opt_u64() -> Option<u64> {
        if kani::any() { Some(kani::any()) } else { None }
    }

    fn any_comparison() -> Comparison {
        Comparison {
            url_exact: kani::any(),
            base_exact: kani::any(),
            status: any_status(),
            merge: any_merge(),
            ahead_by: any_opt_u64(),
            behind_by: any_opt_u64(),
        }
    }

    fn any_opt_comparison() -> Option<Comparison> {
        if kani::any() {
            Some(any_comparison())
        } else {
            None
        }
    }

    fn any_scope() -> Scope {
        let v: u8 = kani::any();
        kani::assume(v < 3);
        match v {
            0 => Scope::OtherPins,
            1 => Scope::ActiveDifferent,
            _ => Scope::ActiveExact,
        }
    }

    fn any_opt_i64() -> Option<i64> {
        if kani::any() { Some(kani::any()) } else { None }
    }

    fn any_cache() -> Cache {
        Cache {
            scope: any_scope(),
            attempt_active: kani::any(),
            selected_digest: kani::any(),
            success: kani::any(),
            available: kani::any(),
            checked: kani::any(),
            finished: any_opt_i64(),
            due: kani::any(),
            at: kani::any(),
        }
    }

    fn eligible_probe(p: Probe) -> bool {
        p.protocol == 1
            && !p.same_digest
            && p.version == Version::Newer
            && !p.dirty
            && !p.prerelease
            && !p.metadata
            && !p.same_commit
    }

    fn exact_forward(cmp: Comparison) -> bool {
        cmp.url_exact
            && cmp.base_exact
            && cmp.status == Status::Ahead
            && cmp.merge == Merge::Installed
            && cmp.ahead_by.is_some_and(|n| n > 0)
            && cmp.behind_by == Some(0)
    }

    fn exact_inverse(cmp: Comparison) -> bool {
        cmp.url_exact
            && cmp.base_exact
            && cmp.status == Status::Behind
            && cmp.merge == Merge::Published
            && cmp.ahead_by == Some(0)
            && cmp.behind_by.is_some_and(|n| n > 0)
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn u_precedence() {
        let p = any_probe();
        let out = order(p, None);
        if p.protocol != 1 {
            assert_eq!(out, Order::Unsupported);
        } else if p.same_digest {
            assert_eq!(out, Order::Identical);
        } else if p.version == Version::Older {
            assert_eq!(out, Order::InstalledNewer);
        } else if p.dirty {
            assert_eq!(out, Order::Dirty);
        } else if p.prerelease || p.metadata {
            assert_eq!(out, Order::Unreleased);
        } else if p.same_commit {
            assert_eq!(out, Order::Rebuilt);
        } else if p.version == Version::Equal {
            assert_eq!(out, Order::VersionConflict);
        } else {
            assert_eq!(out, Order::Compare);
        }
        assert_eq!(out == Order::Compare, eligible_probe(p));
        kani::cover!(out == Order::Unsupported && p.same_digest);
        kani::cover!(out == Order::Identical);
        kani::cover!(out == Order::InstalledNewer);
        kani::cover!(out == Order::Dirty);
        kani::cover!(out == Order::Unreleased && p.prerelease);
        kani::cover!(out == Order::Unreleased && !p.prerelease && p.metadata);
        kani::cover!(out == Order::Rebuilt);
        kani::cover!(out == Order::VersionConflict);
        kani::cover!(out == Order::Compare);
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn u_descendant() {
        let p = any_probe();
        let c = any_opt_comparison();
        let out = order(p, c);
        assert_eq!(
            out == Order::Available,
            eligible_probe(p) && c.is_some_and(exact_forward)
        );
        if let Some(cmp) = c
            && eligible_probe(p)
            && (!cmp.url_exact || !cmp.base_exact || cmp.merge == Merge::Invalid)
        {
            assert_eq!(out, Order::BadBinding);
        }
        kani::cover!(out == Order::Available);
        kani::cover!(
            eligible_probe(p)
                && matches!(
                    c,
                    Some(cmp)
                        if cmp.url_exact
                            && cmp.base_exact
                            && cmp.status == Status::Ahead
                            && cmp.merge != Merge::Installed
                )
                && out != Order::Available
        );
        kani::cover!(
            eligible_probe(p)
                && matches!(c, Some(cmp) if !cmp.url_exact || !cmp.base_exact)
                && out == Order::BadBinding
        );
        kani::cover!(
            eligible_probe(p)
                && matches!(
                    c,
                    Some(cmp)
                        if cmp.url_exact
                            && cmp.base_exact
                            && cmp.status == Status::Ahead
                            && cmp.merge == Merge::Installed
                            && (cmp.ahead_by.is_none()
                                || cmp.ahead_by == Some(0)
                                || cmp.behind_by != Some(0))
                )
                && out == Order::Unverified
        );
        kani::cover!(
            eligible_probe(p)
                && matches!(
                    c,
                    Some(cmp)
                        if cmp.url_exact
                            && cmp.base_exact
                            && cmp.status != Status::Ahead
                            && cmp.merge == Merge::Installed
                            && cmp.ahead_by.is_some_and(|n| n > 0)
                            && cmp.behind_by == Some(0)
                )
                && out == Order::Unverified
        );
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn u_inverse() {
        let p = any_probe();
        let c = any_opt_comparison();
        let out = order(p, c);
        assert_eq!(
            out == Order::InstalledAhead,
            eligible_probe(p) && c.is_some_and(exact_inverse)
        );
        kani::cover!(out == Order::InstalledAhead);
        kani::cover!(
            eligible_probe(p)
                && matches!(c, Some(cmp) if cmp.status == Status::Behind && !exact_inverse(cmp))
                && out != Order::InstalledAhead
                && out != Order::Available
        );
        kani::cover!(
            eligible_probe(p)
                && matches!(
                    c,
                    Some(cmp)
                        if cmp.url_exact
                            && cmp.base_exact
                            && cmp.merge != Merge::Invalid
                            && cmp.status == Status::Behind
                            && !exact_inverse(cmp)
                )
                && out == Order::Unverified
        );
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn u_progress() {
        let p = any_probe();
        let cmp = any_comparison();
        let init = order(p, None);
        let after = order(p, Some(cmp));
        assert_ne!(after, Order::Compare);
        if init != Order::Compare {
            assert_eq!(after, init);
        } else {
            assert!(matches!(
                after,
                Order::BadBinding | Order::Unverified | Order::InstalledAhead | Order::Available
            ));
        }
        kani::cover!(init == Order::Compare && after == Order::Available);
        kani::cover!(init == Order::Compare && after == Order::BadBinding);
        kani::cover!(init == Order::Compare && after == Order::Unverified);
        kani::cover!(init == Order::Compare && after == Order::InstalledAhead);
        kani::cover!(init != Order::Compare && after == init);
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn u_notice_scope() {
        let c = any_cache();
        let out = notice(&c);
        if c.scope == Scope::OtherPins {
            assert_eq!(out, Notice::Hidden);
        }
        if c.scope == Scope::ActiveDifferent && !c.selected_digest {
            assert_eq!(out, Notice::Hidden);
        }
        if c.selected_digest {
            assert_ne!(out, Notice::Available);
        }
        if out == Notice::Available {
            assert_eq!(c.scope, Scope::ActiveExact);
            assert!(!c.selected_digest);
            assert!(c.available);
        }
        kani::cover!(c.scope == Scope::OtherPins && c.selected_digest && out == Notice::Hidden);
        kani::cover!(
            c.scope == Scope::ActiveDifferent && !c.selected_digest && out == Notice::Hidden
        );
        kani::cover!(
            c.scope == Scope::ActiveDifferent && c.selected_digest && out == Notice::Current
        );
        kani::cover!(
            c.scope == Scope::ActiveDifferent && c.selected_digest && out == Notice::Stale
        );
        kani::cover!(c.scope == Scope::ActiveExact && out == Notice::Available);
        kani::cover!(c.scope == Scope::ActiveExact && c.selected_digest && out == Notice::Current);
        kani::cover!(
            c.scope == Scope::ActiveExact
                && !c.selected_digest
                && !c.available
                && out == Notice::Current
        );
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn u_notice_time() {
        let c = any_cache();
        let out = notice(&c);
        let visible = match c.scope {
            Scope::OtherPins => false,
            Scope::ActiveDifferent => c.selected_digest,
            Scope::ActiveExact => true,
        };
        let fresh_time = c.checked > 0
            && c.finished
                .is_some_and(|f| c.checked <= f && f <= c.at && c.at < c.due);
        let fresh = c.attempt_active && c.success && fresh_time;
        if !visible {
            assert_eq!(out, Notice::Hidden);
        } else if !fresh {
            assert_eq!(out, Notice::Stale);
        } else if !c.selected_digest && c.available {
            assert_eq!(out, Notice::Available);
        } else {
            assert_eq!(out, Notice::Current);
        }
        if matches!(out, Notice::Current | Notice::Available) {
            assert!(visible && fresh);
        }
        kani::cover!(out == Notice::Current);
        kani::cover!(out == Notice::Available);
        kani::cover!(
            visible && c.attempt_active && !c.success && fresh_time && out == Notice::Stale
        );
        kani::cover!(visible && c.finished.is_none() && out == Notice::Stale);
        kani::cover!(
            visible
                && c.finished
                    .is_some_and(|f| f > c.at && c.checked > 0 && c.checked <= f && c.at < c.due)
                && out == Notice::Stale
        );
        kani::cover!(
            visible
                && c.attempt_active
                && c.success
                && c.checked > 0
                && c.finished.is_some_and(|f| c.checked <= f && f <= c.at)
                && c.at == c.due
                && out == Notice::Stale
        );
    }
}
