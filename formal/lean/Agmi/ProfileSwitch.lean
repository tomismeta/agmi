namespace Agmi.ProfileSwitch

inductive Phase where
  | none
  | prepared
  | draining
  | quiesced
  | selected
  | restoring
  | complete
  deriving DecidableEq, Repr

inductive SelectedProfile where
  | source
  | target
  | foreign
  | corrupt
  deriving DecidableEq, Repr

inductive SwitchAction where
  | prepare
  | drainSource
  | quiesceSource
  | commitSelection
  | restoreSourceAndTarget
  | verifyAndFinish
  | recoverSource
  | hold
  deriving DecidableEq, Repr

structure SwitchState where
  phase : Phase
  selected : SelectedProfile
  cancelled : Bool
  targetOriginallyPaused : Bool
  explicitResume : Bool
  updatePending : Bool
  deriving DecidableEq, Repr

structure SwitchEvidence where
  leaseHeld : Bool
  sourceAuthorityMatches : Bool
  targetAuthorityMatches : Bool
  targetValid : Bool
  drainVerified : Bool
  stoppedVerified : Bool
  sourcePauseMatches : Bool
  targetIntentMatches : Bool
  targetRunningVerified : Bool
  targetProfileAware : Bool
  deriving DecidableEq, Repr

def nextAction (s : SwitchState) (e : SwitchEvidence) : SwitchAction :=
  if s.updatePending || !e.leaseHeld then
    .hold
  else if s.selected == .foreign || s.selected == .corrupt then
    .hold
  else if s.cancelled then
    if s.selected == .source
        && (s.phase == .none || s.phase == .prepared || s.phase == .draining || s.phase == .quiesced)
        && e.sourceAuthorityMatches && e.sourcePauseMatches then
      .recoverSource
    else
      .hold
  else
    match s.phase, s.selected with
    | .none, .source =>
      if e.sourceAuthorityMatches && e.targetAuthorityMatches && e.targetValid && e.targetProfileAware then
        .prepare
      else
        .hold
    | .prepared, .source =>
      if e.sourceAuthorityMatches && e.targetAuthorityMatches && e.targetValid then
        .drainSource
      else
        .hold
    | .draining, .source =>
      if e.sourceAuthorityMatches && e.drainVerified then
        .quiesceSource
      else
        .hold
    | .quiesced, .source =>
      if e.sourceAuthorityMatches && e.targetAuthorityMatches && e.targetValid
          && e.drainVerified && e.stoppedVerified && e.targetProfileAware then
        .commitSelection
      else
        .hold
    | .quiesced, .target =>
      if e.targetAuthorityMatches && e.targetValid && e.targetIntentMatches then
        .restoreSourceAndTarget
      else
        .hold
    | .selected, .target =>
      if e.targetAuthorityMatches && e.targetValid && e.targetIntentMatches then
        .restoreSourceAndTarget
      else
        .hold
    | .restoring, .target =>
      if e.targetAuthorityMatches && e.targetRunningVerified then
        .verifyAndFinish
      else
        .hold
    | _, _ => .hold

def startupAllowed (selectedMatchesProfile recordValid : Bool) (switchPhase : Phase)
    (updatePending authorityMatches : Bool) : Bool :=
  selectedMatchesProfile && recordValid && !updatePending && authorityMatches
    && (switchPhase == .none || switchPhase == .restoring || switchPhase == .complete)

def mayRestoreSourcePause (s : SwitchState) (e : SwitchEvidence) (sourcePauseOwned : Bool) : Bool :=
  if s.updatePending || !e.leaseHeld || !sourcePauseOwned
      || !e.sourceAuthorityMatches || !e.sourcePauseMatches then
    false
  else
    (s.phase == .selected && s.selected == .target && !s.cancelled)
      || (s.cancelled
          && (s.phase == .prepared || s.phase == .draining || s.phase == .quiesced)
          && s.selected == .source)

def mayResumeTarget (s : SwitchState) (e : SwitchEvidence) : Bool :=
  !s.updatePending && !s.cancelled && s.explicitResume
    && s.selected == .target && s.phase == .selected
    && e.leaseHeld && e.targetAuthorityMatches && e.targetValid && e.targetIntentMatches

def downgradeAllowed (namedProfileActive targetProfileAware switchPending : Bool) : Bool :=
  !switchPending && (!namedProfileActive || targetProfileAware)

theorem commit_requires_drain_stopped_and_authority (s : SwitchState) (e : SwitchEvidence)
    (h : nextAction s e = .commitSelection) :
    s.updatePending = false ∧ s.cancelled = false ∧ s.phase = .quiesced ∧ s.selected = .source ∧
    e.leaseHeld = true ∧ e.sourceAuthorityMatches = true ∧ e.targetAuthorityMatches = true ∧
    e.targetValid = true ∧ e.drainVerified = true ∧ e.stoppedVerified = true ∧
    e.targetProfileAware = true := by
  unfold nextAction at h
  cases hph : s.phase <;> cases hsel : s.selected <;> simp_all
  all_goals repeat (split at h <;> try simp_all)

theorem startup_requires_verified_active_unfenced
    (selectedMatches recordValid : Bool) (phase : Phase) (updatePending authorityMatches : Bool)
    (h : startupAllowed selectedMatches recordValid phase updatePending authorityMatches = true) :
    selectedMatches = true ∧ recordValid = true ∧ updatePending = false ∧
    authorityMatches = true ∧ (phase = .none ∨ phase = .restoring ∨ phase = .complete) := by
  unfold startupAllowed at h
  cases phase <;> simp_all

theorem no_implicit_target_resume (s : SwitchState) (e : SwitchEvidence)
    (h : s.explicitResume = false) :
    mayResumeTarget s e = false := by
  simp [mayResumeTarget, h]

theorem resume_requires_selected_target_and_authority (s : SwitchState) (e : SwitchEvidence)
    (h : mayResumeTarget s e = true) :
    s.updatePending = false ∧ s.cancelled = false ∧ s.explicitResume = true ∧
    s.phase = .selected ∧ s.selected = .target ∧ e.leaseHeld = true ∧
    e.targetAuthorityMatches = true ∧ e.targetValid = true ∧ e.targetIntentMatches = true := by
  unfold mayResumeTarget at h
  cases hph : s.phase <;> cases hsel : s.selected <;> simp_all

theorem source_restore_requires_owned_and_exact_authority
    (s : SwitchState) (e : SwitchEvidence) (owned : Bool)
    (h : mayRestoreSourcePause s e owned = true) :
    owned = true ∧ s.updatePending = false ∧ e.leaseHeld = true ∧
    e.sourceAuthorityMatches = true ∧ e.sourcePauseMatches = true := by
  unfold mayRestoreSourcePause at h
  cases owned <;> cases hup : s.updatePending <;> cases hlh : e.leaseHeld <;>
    cases hsa : e.sourceAuthorityMatches <;> cases hsp : e.sourcePauseMatches <;>
    simp_all

theorem update_pending_always_holds (s : SwitchState) (e : SwitchEvidence) (owned : Bool)
    (h : s.updatePending = true) :
    nextAction s e = .hold ∧ mayResumeTarget s e = false ∧
    mayRestoreSourcePause s e owned = false := by
  simp [nextAction, mayResumeTarget, mayRestoreSourcePause, h]

theorem foreign_or_corrupt_always_holds (s : SwitchState) (e : SwitchEvidence) (owned : Bool)
    (h : s.selected = .foreign ∨ s.selected = .corrupt) :
    nextAction s e = .hold ∧ mayResumeTarget s e = false ∧
    mayRestoreSourcePause s e owned = false := by
  cases h with
  | inl hf => simp [nextAction, mayResumeTarget, mayRestoreSourcePause, hf]
  | inr hc => simp [nextAction, mayResumeTarget, mayRestoreSourcePause, hc]

theorem cancelled_never_commits_or_resumes (s : SwitchState) (e : SwitchEvidence)
    (h : s.cancelled = true) :
    nextAction s e ≠ .commitSelection ∧ mayResumeTarget s e = false := by
  constructor
  · unfold nextAction
    split <;> simp_all
    split <;> simp_all
    split <;> simp_all
  · simp [mayResumeTarget, h]

theorem crash_at_selected_preserves_monotonic_forward (s : SwitchState) (e : SwitchEvidence)
    (h : s.selected = .target) :
    nextAction s e ≠ .prepare ∧ nextAction s e ≠ .drainSource ∧
    nextAction s e ≠ .quiesceSource ∧ nextAction s e ≠ .commitSelection ∧
    nextAction s e ≠ .recoverSource := by
  unfold nextAction
  cases hph : s.phase <;> simp_all <;> grind

theorem downgrade_refused_when_named_active_and_unaware
    (namedActive targetAware switchPending : Bool)
    (h : (namedActive = true ∧ targetAware = false) ∨ switchPending = true) :
    downgradeAllowed namedActive targetAware switchPending = false := by
  cases h with
  | inl h1 => simp [downgradeAllowed, h1.1, h1.2]
  | inr h2 => simp [downgradeAllowed, h2]

end Agmi.ProfileSwitch
