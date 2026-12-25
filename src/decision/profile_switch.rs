//! Pure single-active multi-profile switching decision kernel.
//!
//! Models the authorization boundary between active profile selection, drain/quiesce
//! fencing, monotonic post-selection crash recovery, source pause restoration,
//! explicit target resume, managed daemon startup gating, and N−1 downgrade fencing.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Phase {
    None = 0,
    Prepared = 1,
    Draining = 2,
    Quiesced = 3,
    Selected = 4,
    Restoring = 5,
    Complete = 6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum SelectedProfile {
    Source = 0,
    Target = 1,
    Foreign = 2,
    Corrupt = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum SwitchAction {
    Prepare = 0,
    DrainSource = 1,
    QuiesceSource = 2,
    CommitSelection = 3,
    RestoreSourceAndTarget = 4,
    VerifyAndFinish = 5,
    RecoverSource = 6,
    Hold = 7,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SwitchState {
    pub phase: Phase,
    pub selected: SelectedProfile,
    pub cancelled: bool,
    pub target_originally_paused: bool,
    pub explicit_resume: bool,
    pub update_pending: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SwitchEvidence {
    pub lease_held: bool,
    pub source_authority_matches: bool,
    pub target_authority_matches: bool,
    pub target_valid: bool,
    pub drain_verified: bool,
    pub stopped_verified: bool,
    pub source_pause_matches: bool,
    pub target_intent_matches: bool,
    pub target_running_verified: bool,
    pub target_profile_aware: bool,
}

pub(crate) const fn next_action(s: SwitchState, e: &SwitchEvidence) -> SwitchAction {
    if s.update_pending || !e.lease_held {
        return SwitchAction::Hold;
    }
    if matches!(
        s.selected,
        SelectedProfile::Foreign | SelectedProfile::Corrupt
    ) {
        return SwitchAction::Hold;
    }
    if s.cancelled {
        if matches!(s.selected, SelectedProfile::Source)
            && matches!(
                s.phase,
                Phase::None | Phase::Prepared | Phase::Draining | Phase::Quiesced
            )
            && e.source_authority_matches
            && e.source_pause_matches
        {
            return SwitchAction::RecoverSource;
        }
        return SwitchAction::Hold;
    }
    match (s.phase, s.selected) {
        (Phase::None, SelectedProfile::Source)
            if e.source_authority_matches
                && e.target_authority_matches
                && e.target_valid
                && e.target_profile_aware =>
        {
            SwitchAction::Prepare
        }
        (Phase::Prepared, SelectedProfile::Source)
            if e.source_authority_matches && e.target_authority_matches && e.target_valid =>
        {
            SwitchAction::DrainSource
        }
        (Phase::Draining, SelectedProfile::Source)
            if e.source_authority_matches && e.drain_verified =>
        {
            SwitchAction::QuiesceSource
        }
        (Phase::Quiesced, SelectedProfile::Source)
            if e.source_authority_matches
                && e.target_authority_matches
                && e.target_valid
                && e.drain_verified
                && e.stopped_verified
                && e.target_profile_aware =>
        {
            SwitchAction::CommitSelection
        }
        (Phase::Quiesced | Phase::Selected, SelectedProfile::Target)
            if e.target_authority_matches && e.target_valid && e.target_intent_matches =>
        {
            SwitchAction::RestoreSourceAndTarget
        }
        (Phase::Restoring, SelectedProfile::Target)
            if e.target_authority_matches && e.target_running_verified =>
        {
            SwitchAction::VerifyAndFinish
        }
        _ => SwitchAction::Hold,
    }
}

pub(crate) const fn startup_allowed(
    selected_matches_profile: bool,
    record_valid: bool,
    switch_phase: Phase,
    update_pending: bool,
    authority_matches: bool,
) -> bool {
    selected_matches_profile
        && record_valid
        && !update_pending
        && authority_matches
        && matches!(
            switch_phase,
            Phase::None | Phase::Restoring | Phase::Complete
        )
}

pub(crate) const fn may_restore_source_pause(
    s: SwitchState,
    e: &SwitchEvidence,
    source_pause_owned: bool,
) -> bool {
    if s.update_pending
        || !e.lease_held
        || !source_pause_owned
        || !e.source_authority_matches
        || !e.source_pause_matches
    {
        return false;
    }
    (matches!(s.phase, Phase::Selected)
        && matches!(s.selected, SelectedProfile::Target)
        && !s.cancelled)
        || (s.cancelled
            && matches!(s.phase, Phase::Prepared | Phase::Draining | Phase::Quiesced)
            && matches!(s.selected, SelectedProfile::Source))
}

pub(crate) const fn may_resume_target(s: SwitchState, e: &SwitchEvidence) -> bool {
    !s.update_pending
        && !s.cancelled
        && s.explicit_resume
        && matches!(s.selected, SelectedProfile::Target)
        && matches!(s.phase, Phase::Selected)
        && e.lease_held
        && e.target_authority_matches
        && e.target_valid
        && e.target_intent_matches
}

pub(crate) const fn downgrade_allowed(
    named_profile_active: bool,
    target_profile_aware: bool,
    switch_pending: bool,
) -> bool {
    !switch_pending && (!named_profile_active || target_profile_aware)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_phase() -> Phase {
        match kani::any::<u8>() % 7 {
            0 => Phase::None,
            1 => Phase::Prepared,
            2 => Phase::Draining,
            3 => Phase::Quiesced,
            4 => Phase::Selected,
            5 => Phase::Restoring,
            _ => Phase::Complete,
        }
    }

    fn any_selected() -> SelectedProfile {
        match kani::any::<u8>() % 4 {
            0 => SelectedProfile::Source,
            1 => SelectedProfile::Target,
            2 => SelectedProfile::Foreign,
            _ => SelectedProfile::Corrupt,
        }
    }

    fn any_state() -> SwitchState {
        SwitchState {
            phase: any_phase(),
            selected: any_selected(),
            cancelled: kani::any(),
            target_originally_paused: kani::any(),
            explicit_resume: kani::any(),
            update_pending: kani::any(),
        }
    }

    fn any_evidence() -> SwitchEvidence {
        SwitchEvidence {
            lease_held: kani::any(),
            source_authority_matches: kani::any(),
            target_authority_matches: kani::any(),
            target_valid: kani::any(),
            drain_verified: kani::any(),
            stopped_verified: kani::any(),
            source_pause_matches: kani::any(),
            target_intent_matches: kani::any(),
            target_running_verified: kani::any(),
            target_profile_aware: kani::any(),
        }
    }

    #[kani::proof]
    fn ps_commit_requires_drain_stopped_authority() {
        let s = any_state();
        let e = any_evidence();
        let action = next_action(s, &e);
        if action == SwitchAction::CommitSelection {
            assert!(!s.update_pending);
            assert!(!s.cancelled);
            assert!(s.phase == Phase::Quiesced);
            assert!(s.selected == SelectedProfile::Source);
            assert!(e.lease_held);
            assert!(e.source_authority_matches);
            assert!(e.target_authority_matches);
            assert!(e.target_valid);
            assert!(e.drain_verified);
            assert!(e.stopped_verified);
            assert!(e.target_profile_aware);
        }
        kani::cover!(action == SwitchAction::CommitSelection);
        kani::cover!(action == SwitchAction::Hold);
    }

    #[kani::proof]
    fn ps_startup_requires_selected_verified_unfenced() {
        let selected_matches: bool = kani::any();
        let record_valid: bool = kani::any();
        let phase = any_phase();
        let update_pending: bool = kani::any();
        let authority_matches: bool = kani::any();
        let ok = startup_allowed(
            selected_matches,
            record_valid,
            phase,
            update_pending,
            authority_matches,
        );
        if ok {
            assert!(selected_matches);
            assert!(record_valid);
            assert!(!update_pending);
            assert!(authority_matches);
            assert!(matches!(
                phase,
                Phase::None | Phase::Restoring | Phase::Complete
            ));
        }
        kani::cover!(ok);
        kani::cover!(!ok);
    }

    #[kani::proof]
    fn ps_no_implicit_target_resume_or_stale_source_restore() {
        let s = any_state();
        let e = any_evidence();
        let owned: bool = kani::any();
        let resume = may_resume_target(s, &e);
        if resume {
            assert!(s.explicit_resume);
            assert!(!s.cancelled);
            assert!(!s.update_pending);
            assert!(s.phase == Phase::Selected);
            assert!(s.selected == SelectedProfile::Target);
            assert!(
                e.lease_held
                    && e.target_authority_matches
                    && e.target_valid
                    && e.target_intent_matches
            );
        }
        let restore = may_restore_source_pause(s, &e, owned);
        if restore {
            assert!(owned);
            assert!(!s.update_pending);
            assert!(e.lease_held && e.source_authority_matches && e.source_pause_matches);
        }
        kani::cover!(resume);
        kani::cover!(restore);
        kani::cover!(!resume && !restore);
    }

    #[kani::proof]
    fn ps_update_pending_or_foreign_always_holds() {
        let s = any_state();
        let e = any_evidence();
        let action = next_action(s, &e);
        if s.update_pending
            || matches!(
                s.selected,
                SelectedProfile::Foreign | SelectedProfile::Corrupt
            )
        {
            assert!(action == SwitchAction::Hold);
            assert!(!may_resume_target(s, &e));
            assert!(!may_restore_source_pause(s, &e, true));
        }
        kani::cover!(s.update_pending && action == SwitchAction::Hold);
        kani::cover!(s.selected == SelectedProfile::Corrupt && action == SwitchAction::Hold);
    }

    #[kani::proof]
    fn ps_crash_after_selection_is_monotonic() {
        let s = any_state();
        let e = any_evidence();
        let action = next_action(s, &e);
        if s.selected == SelectedProfile::Target {
            assert!(action != SwitchAction::Prepare);
            assert!(action != SwitchAction::DrainSource);
            assert!(action != SwitchAction::QuiesceSource);
            assert!(action != SwitchAction::CommitSelection);
            assert!(action != SwitchAction::RecoverSource);
        }
        kani::cover!(
            s.phase == Phase::Quiesced
                && s.selected == SelectedProfile::Target
                && action == SwitchAction::RestoreSourceAndTarget
        );
        kani::cover!(
            s.phase == Phase::Restoring
                && s.selected == SelectedProfile::Target
                && action == SwitchAction::VerifyAndFinish
        );
    }

    #[kani::proof]
    fn ps_downgrade_fence_requires_default_or_aware_target() {
        let named_active: bool = kani::any();
        let target_aware: bool = kani::any();
        let switch_pending: bool = kani::any();
        let ok = downgrade_allowed(named_active, target_aware, switch_pending);
        if named_active && !target_aware {
            assert!(!ok);
        }
        if switch_pending {
            assert!(!ok);
        }
        kani::cover!(ok && named_active && target_aware);
        kani::cover!(ok && !named_active && !target_aware);
        kani::cover!(!ok && named_active && !target_aware);
    }
}
