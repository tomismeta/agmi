/-
  Kernel 8: Pure authority-rebind classification, explicit lost-witness risk gating,
  and crash-recoverable publication state machine (`agmi recover rebind`).

  Runtime refinement contract: pre-commit phases never place a recorded anchor
  identity at an authoritative pathname (newly created replacement anchors are
  staged under a temp name and verified non-colliding before publication).
-/
namespace Agmi.Rebind

inductive BindingState where
  | absent
  | absentWithEstablishedMarker
  | presentValid
  | presentLegacyUnanchored
  | presentMismatchedIdentityOrDb
  | malformedOrContradictory
  deriving DecidableEq, Repr

inductive AnchorState where
  | allExact
  | uniformDeviceShift
  | inodesChangedOrMissing
  | laneGatesOnlyChangedOrMissing
  | invalidOrUnsafe
  deriving DecidableEq, Repr

inductive LocationRelation where
  | same
  | movedOldAbsent
  | movedOldPresentOrUncertain
  deriving DecidableEq, Repr

inductive IntentState where
  | none
  | matchingPreCommit
  | matchingCommitted
  | matchingPublishedUnmarked
  | matchingFullyPublished
  | divergentOrCorrupt
  deriving DecidableEq, Repr

inductive RefuseReason where
  | journalInvalidOrUnsupported
  | controllerActiveOrPendingUpdate
  | witnessAheadOfJournal
  | identityOrDatabaseMismatch
  | oldLocationNotAbsent
  | unsafeOrCorruptAuthority
  | intentDiverged
  | approvalMismatch
  | lostWitnessUnacknowledged
  | integerOverflow
  | bindingSizeExceeded
  deriving DecidableEq, Repr

inductive Classification where
  | alreadyBound
  | useExistingAdopt
  | useExistingDeviceRefresh
  | relocation
  | inodeRepair
  | combinedRelocationAndRepair
  | laneRepair
  | lostWitness
  | interruptedRebind
  | refuse (reason : RefuseReason)
  deriving DecidableEq, Repr

structure RebindObservation where
  journalValid : Bool
  controllerStopped : Bool
  pendingManagedUpdate : Bool
  journalDispatchSeq : Nat
  bindingDispatchSeq : Nat
  binding : BindingState
  anchors : AnchorState
  location : LocationRelation
  intent : IntentState
  intentIsLostWitness : Bool
  incrementsSafe : Bool
  bindingSizeSafe : Bool
  deriving DecidableEq, Repr

inductive RebindStep where
  | refuse (reason : RefuseReason)
  | noOpAlreadyBound
  | delegatedToAdopt
  | delegatedToDeviceRefresh
  | syncAnchorsAndStageIntent
  | commitJournal
  | publishBinding
  | markWriter
  | verifyAndClearIntent
  | complete
  | outcomeUncertain
  deriving DecidableEq, Repr

inductive ProtocolPhase where
  | readyToStage
  | intentPreCommit
  | journalCommitted
  | bindingPublished
  | writerMarked
  | complete
  deriving DecidableEq, Repr

structure ProtocolState where
  phase : ProtocolPhase
  journalPaused : Bool
  journalCommitted : Bool
  anchorsDurable : Bool
  intentDurable : Bool
  bindingPublished : Bool
  writerMarked : Bool
  verified : Bool
  lostWitness : Bool
  deriving DecidableEq, Repr

inductive ProtocolOutcome where
  | advanced (next : ProtocolState)
  | refused (reason : RefuseReason)
  | outcomeUncertain
  deriving DecidableEq, Repr

def classify (obs : RebindObservation) : Classification :=
  if !obs.journalValid then
    .refuse .journalInvalidOrUnsupported
  else if !obs.controllerStopped || obs.pendingManagedUpdate then
    .refuse .controllerActiveOrPendingUpdate
  else if obs.intent == .divergentOrCorrupt then
    .refuse .intentDiverged
  else if obs.anchors == .invalidOrUnsafe then
    .refuse .unsafeOrCorruptAuthority
  else
    match obs.intent with
    | .divergentOrCorrupt => .refuse .intentDiverged
    | .matchingPreCommit =>
      let bindingOk : Option RefuseReason :=
        match obs.binding with
        | .absentWithEstablishedMarker | .malformedOrContradictory =>
          some .unsafeOrCorruptAuthority
        | .presentMismatchedIdentityOrDb =>
          some .identityOrDatabaseMismatch
        | .presentValid | .presentLegacyUnanchored =>
          if obs.journalDispatchSeq < obs.bindingDispatchSeq then
            some .witnessAheadOfJournal
          else if obs.location == .movedOldPresentOrUncertain then
            some .oldLocationNotAbsent
          else
            none
        | .absent =>
          if !obs.intentIsLostWitness then
            some .intentDiverged
          else
            none
      match bindingOk with
      | some r => .refuse r
      | none =>
        if !obs.incrementsSafe then
          .refuse .integerOverflow
        else if !obs.bindingSizeSafe then
          .refuse .bindingSizeExceeded
        else
          .interruptedRebind
    | .matchingCommitted =>
      let bindingOk : Option RefuseReason :=
        match obs.binding with
        | .absentWithEstablishedMarker | .malformedOrContradictory =>
          some .unsafeOrCorruptAuthority
        | .presentMismatchedIdentityOrDb =>
          some .identityOrDatabaseMismatch
        | .presentValid | .presentLegacyUnanchored =>
          if obs.journalDispatchSeq < obs.bindingDispatchSeq then
            some .witnessAheadOfJournal
          else if obs.location == .movedOldPresentOrUncertain then
            some .oldLocationNotAbsent
          else
            none
        | .absent =>
          if !obs.intentIsLostWitness then
            some .intentDiverged
          else
            none
      match bindingOk with
      | some r => .refuse r
      | none =>
        if !obs.bindingSizeSafe then
          .refuse .bindingSizeExceeded
        else
          .interruptedRebind
    | .matchingPublishedUnmarked | .matchingFullyPublished =>
      let bindingOk : Option RefuseReason :=
        match obs.binding with
        | .presentValid =>
          if obs.journalDispatchSeq < obs.bindingDispatchSeq then
            some .witnessAheadOfJournal
          else
            none
        | .presentMismatchedIdentityOrDb =>
          some .identityOrDatabaseMismatch
        | .absent | .absentWithEstablishedMarker | .presentLegacyUnanchored | .malformedOrContradictory =>
          some .intentDiverged
      match bindingOk with
      | some r => .refuse r
      | none =>
        if !obs.bindingSizeSafe then
          .refuse .bindingSizeExceeded
        else
          .interruptedRebind
    | .none =>
      match obs.binding with
      | .malformedOrContradictory | .absentWithEstablishedMarker =>
        .refuse .unsafeOrCorruptAuthority
      | .presentMismatchedIdentityOrDb =>
        .refuse .identityOrDatabaseMismatch
      | .presentLegacyUnanchored =>
        if obs.journalDispatchSeq < obs.bindingDispatchSeq then
          .refuse .witnessAheadOfJournal
        else
          match obs.location with
          | .same => .useExistingAdopt
          | .movedOldPresentOrUncertain => .refuse .oldLocationNotAbsent
          | .movedOldAbsent =>
            if !obs.incrementsSafe then
              .refuse .integerOverflow
            else if !obs.bindingSizeSafe then
              .refuse .bindingSizeExceeded
            else
              .combinedRelocationAndRepair
      | .absent =>
        match obs.anchors with
        | .allExact | .uniformDeviceShift => .refuse .unsafeOrCorruptAuthority
        | .inodesChangedOrMissing | .laneGatesOnlyChangedOrMissing | .invalidOrUnsafe =>
          if !obs.incrementsSafe then
            .refuse .integerOverflow
          else if !obs.bindingSizeSafe then
            .refuse .bindingSizeExceeded
          else
            .lostWitness
      | .presentValid =>
        if obs.journalDispatchSeq < obs.bindingDispatchSeq then
          .refuse .witnessAheadOfJournal
        else
          match obs.location, obs.anchors with
          | .same, .allExact => .alreadyBound
          | .same, .uniformDeviceShift => .useExistingDeviceRefresh
          | .movedOldPresentOrUncertain, _ => .refuse .oldLocationNotAbsent
          | .same, .laneGatesOnlyChangedOrMissing =>
            if !obs.incrementsSafe then .refuse .integerOverflow
            else if !obs.bindingSizeSafe then .refuse .bindingSizeExceeded
            else .laneRepair
          | .same, .inodesChangedOrMissing =>
            if !obs.incrementsSafe then .refuse .integerOverflow
            else if !obs.bindingSizeSafe then .refuse .bindingSizeExceeded
            else .inodeRepair
          | .movedOldAbsent, .allExact =>
            if !obs.incrementsSafe then .refuse .integerOverflow
            else if !obs.bindingSizeSafe then .refuse .bindingSizeExceeded
            else .relocation
          | .movedOldAbsent, .uniformDeviceShift
          | .movedOldAbsent, .inodesChangedOrMissing
          | .movedOldAbsent, .laneGatesOnlyChangedOrMissing =>
            if !obs.incrementsSafe then .refuse .integerOverflow
            else if !obs.bindingSizeSafe then .refuse .bindingSizeExceeded
            else .combinedRelocationAndRepair
          | _, .invalidOrUnsafe => .refuse .unsafeOrCorruptAuthority

def requiresLostWitnessAck (obs : RebindObservation) : Bool :=
  match classify obs with
  | .lostWitness => true
  | .interruptedRebind => obs.intentIsLostWitness
  | _ => false

def isMutatingStep (step : RebindStep) : Bool :=
  match step with
  | .syncAnchorsAndStageIntent
  | .commitJournal
  | .publishBinding
  | .markWriter
  | .verifyAndClearIntent
  | .complete => true
  | _ => false

def decideStep
    (obs : RebindObservation)
    (approvalMatches : Bool)
    (lostWitnessAcked : Bool)
    (anchorsSynced : Bool)
    (bindingMatchesTarget : Bool)
    (writerMarkedTarget : Bool)
    (verifyOk : Option Bool) : RebindStep :=
  match classify obs with
  | .refuse r => .refuse r
  | .alreadyBound => .noOpAlreadyBound
  | .useExistingAdopt => .delegatedToAdopt
  | .useExistingDeviceRefresh => .delegatedToDeviceRefresh
  | .relocation
  | .inodeRepair
  | .combinedRelocationAndRepair
  | .laneRepair
  | .lostWitness
  | .interruptedRebind =>
    if !approvalMatches then
      .refuse .approvalMismatch
    else if requiresLostWitnessAck obs && !lostWitnessAcked then
      .refuse .lostWitnessUnacknowledged
    else
      match obs.intent with
      | .none => .syncAnchorsAndStageIntent
      | .matchingPreCommit =>
        if !anchorsSynced then .refuse .intentDiverged else .commitJournal
      | .matchingCommitted =>
        if !bindingMatchesTarget then
          .publishBinding
        else if !writerMarkedTarget then
          .markWriter
        else
          match verifyOk with
          | none => .verifyAndClearIntent
          | some true => .complete
          | some false => .outcomeUncertain
      | .matchingPublishedUnmarked =>
        if !bindingMatchesTarget then
          .refuse .intentDiverged
        else if !writerMarkedTarget then
          .markWriter
        else
          match verifyOk with
          | none => .verifyAndClearIntent
          | some true => .complete
          | some false => .outcomeUncertain
      | .matchingFullyPublished =>
        if !bindingMatchesTarget || !writerMarkedTarget then
          .refuse .intentDiverged
        else
          match verifyOk with
          | none => .verifyAndClearIntent
          | some true => .complete
          | some false => .outcomeUncertain
      | .divergentOrCorrupt => .refuse .intentDiverged

def progressRank (p : ProtocolPhase) : Nat :=
  match p with
  | .readyToStage => 5
  | .intentPreCommit => 4
  | .journalCommitted => 3
  | .bindingPublished => 2
  | .writerMarked => 1
  | .complete => 0

def supportedState (s : ProtocolState) : Bool :=
  match s.phase with
  | .readyToStage =>
    !s.journalCommitted && !s.intentDurable && !s.bindingPublished && !s.writerMarked && !s.verified
  | .intentPreCommit =>
    !s.journalCommitted && s.anchorsDurable && s.intentDurable && !s.bindingPublished && !s.writerMarked && !s.verified
  | .journalCommitted =>
    s.journalPaused && s.journalCommitted && s.anchorsDurable && s.intentDurable && !s.bindingPublished && !s.writerMarked && !s.verified
  | .bindingPublished =>
    s.journalPaused && s.journalCommitted && s.anchorsDurable && s.intentDurable && s.bindingPublished && !s.writerMarked && !s.verified
  | .writerMarked =>
    s.journalPaused && s.journalCommitted && s.anchorsDurable && s.intentDurable && s.bindingPublished && s.writerMarked && !s.verified
  | .complete =>
    s.journalPaused && s.journalCommitted && s.anchorsDurable && !s.intentDurable && s.bindingPublished && s.writerMarked && s.verified

def ordinaryUnpausedWriterCanDispatch (s : ProtocolState) : Bool :=
  s.bindingPublished && s.writerMarked && !s.journalPaused

def protocolStep
    (s : ProtocolState)
    (approvalMatches : Bool)
    (lostWitnessAcked : Bool)
    (verifyOk : Bool) : ProtocolOutcome :=
  if !supportedState s then
    .refused .intentDiverged
  else if s.phase == .complete then
    .advanced s
  else if !approvalMatches then
    .refused .approvalMismatch
  else if s.lostWitness && !lostWitnessAcked then
    .refused .lostWitnessUnacknowledged
  else
    match s.phase with
    | .readyToStage =>
      .advanced { s with phase := .intentPreCommit, anchorsDurable := true, intentDurable := true }
    | .intentPreCommit =>
      .advanced { s with phase := .journalCommitted, journalPaused := true, journalCommitted := true }
    | .journalCommitted =>
      .advanced { s with phase := .bindingPublished, bindingPublished := true }
    | .bindingPublished =>
      .advanced { s with phase := .writerMarked, writerMarked := true }
    | .writerMarked =>
      if verifyOk then
        .advanced { s with phase := .complete, intentDurable := false, verified := true }
      else
        .outcomeUncertain
    | .complete => .advanced s

/-! ### Safety, Authorization, Crash-Recovery & Termination Theorems (18) -/

theorem absent_binding_never_mutates_without_ack
    (obs : RebindObservation) (approval anchorsSynced bindingMatches writerMarked : Bool)
    (verifyOk : Option Bool)
    (habs : obs.binding = .absent) :
    isMutatingStep (decideStep obs approval false anchorsSynced bindingMatches writerMarked verifyOk) = false := by
  have hcls : classify obs = .lostWitness ∨ (classify obs = .interruptedRebind ∧ obs.intentIsLostWitness = true) ∨ ∃ r, classify obs = .refuse r := by
    unfold classify
    cases obs.journalValid
    · exact Or.inr (Or.inr ⟨.journalInvalidOrUnsupported, by simp⟩)
    · cases obs.controllerStopped
      · exact Or.inr (Or.inr ⟨.controllerActiveOrPendingUpdate, by simp⟩)
      · cases obs.pendingManagedUpdate
        · cases obs.intent <;> cases obs.anchors <;>
            cases obs.intentIsLostWitness <;> cases obs.incrementsSafe <;>
            cases obs.bindingSizeSafe <;> simp [habs]
        · exact Or.inr (Or.inr ⟨.controllerActiveOrPendingUpdate, by simp⟩)
  unfold decideStep
  rcases hcls with hlw | ⟨hir, hflag⟩ | ⟨r, hr⟩
  · cases approval <;> simp [hlw, requiresLostWitnessAck, isMutatingStep]
  · cases approval <;> simp [hir, hflag, requiresLostWitnessAck, isMutatingStep]
  · simp [hr, isMutatingStep]

theorem old_location_present_blocks_interrupted_commit
    (obs : RebindObservation)
    (hi : obs.intent = .matchingPreCommit ∨ obs.intent = .matchingCommitted)
    (hb : obs.binding = .presentValid ∨ obs.binding = .presentLegacyUnanchored)
    (hl : obs.location = .movedOldPresentOrUncertain) :
    ∃ r, classify obs = .refuse r := by
  unfold classify
  cases obs.journalValid
  · exact ⟨.journalInvalidOrUnsupported, by simp⟩
  · cases obs.controllerStopped
    · exact ⟨.controllerActiveOrPendingUpdate, by simp⟩
    · cases obs.pendingManagedUpdate
      · rcases hi with h | h <;> cases obs.anchors <;> rcases hb with hb' | hb' <;>
          by_cases hseq : obs.journalDispatchSeq < obs.bindingDispatchSeq <;>
          simp [h, hb', hl, hseq]
      · exact ⟨.controllerActiveOrPendingUpdate, by simp⟩

theorem lost_witness_requires_ack
    (obs : RebindObservation) (approval anchorsSynced bindingMatches writerMarked : Bool)
    (verifyOk : Option Bool)
    (hreq : requiresLostWitnessAck obs = true) :
    isMutatingStep (decideStep obs approval false anchorsSynced bindingMatches writerMarked verifyOk) = false := by
  unfold requiresLostWitnessAck at hreq
  unfold decideStep
  cases h : classify obs <;> simp [h] at hreq ⊢
  · cases approval <;> simp [isMutatingStep, requiresLostWitnessAck, h]
  · cases approval <;> simp [isMutatingStep, requiresLostWitnessAck, h, hreq]

theorem approval_mismatch_never_mutates
    (obs : RebindObservation) (acked anchorsSynced bindingMatches writerMarked : Bool)
    (verifyOk : Option Bool) :
    isMutatingStep (decideStep obs false acked anchorsSynced bindingMatches writerMarked verifyOk) = false := by
  unfold decideStep
  cases classify obs <;> rfl

theorem controller_active_or_pending_update_refuses
    (obs : RebindObservation)
    (h : obs.controllerStopped = false ∨ obs.pendingManagedUpdate = true) :
    ∃ r, classify obs = .refuse r := by
  unfold classify
  cases hv : obs.journalValid
  · exact ⟨.journalInvalidOrUnsupported, by simp⟩
  · rcases h with hstop | hpend
    · exact ⟨.controllerActiveOrPendingUpdate, by simp [hstop]⟩
    · exact ⟨.controllerActiveOrPendingUpdate, by simp [hpend]⟩

theorem witness_ahead_always_refuses
    (obs : RebindObservation)
    (hb : obs.binding = .presentValid ∨ obs.binding = .presentLegacyUnanchored)
    (hahead : obs.journalDispatchSeq < obs.bindingDispatchSeq) :
    ∃ r, classify obs = .refuse r := by
  unfold classify
  cases hv : obs.journalValid
  · exact ⟨.journalInvalidOrUnsupported, by simp⟩
  · cases hstop : obs.controllerStopped
    · exact ⟨.controllerActiveOrPendingUpdate, by simp⟩
    · cases hpend : obs.pendingManagedUpdate
      · cases hi : obs.intent <;> cases ha : obs.anchors <;> rcases hb with h | h <;>
          simp [h, hahead]
      · exact ⟨.controllerActiveOrPendingUpdate, by simp⟩

theorem established_marker_without_binding_refuses
    (obs : RebindObservation)
    (hb : obs.binding = .absentWithEstablishedMarker) :
    ∃ r, classify obs = .refuse r := by
  unfold classify
  cases hv : obs.journalValid
  · exact ⟨.journalInvalidOrUnsupported, by simp⟩
  · cases hstop : obs.controllerStopped
    · exact ⟨.controllerActiveOrPendingUpdate, by simp⟩
    · cases hpend : obs.pendingManagedUpdate
      · cases hi : obs.intent <;> cases ha : obs.anchors <;> simp [hb]
      · exact ⟨.controllerActiveOrPendingUpdate, by simp⟩

theorem identity_or_db_mismatch_refuses
    (obs : RebindObservation)
    (hb : obs.binding = .presentMismatchedIdentityOrDb) :
    ∃ r, classify obs = .refuse r := by
  unfold classify
  cases hv : obs.journalValid
  · exact ⟨.journalInvalidOrUnsupported, by simp⟩
  · cases hstop : obs.controllerStopped
    · exact ⟨.controllerActiveOrPendingUpdate, by simp⟩
    · cases hpend : obs.pendingManagedUpdate
      · cases hi : obs.intent <;> cases ha : obs.anchors <;> simp [hb]
      · exact ⟨.controllerActiveOrPendingUpdate, by simp⟩

theorem relocation_requires_old_location_absent
    (obs : RebindObservation)
    (hrel : classify obs = .relocation ∨ classify obs = .combinedRelocationAndRepair) :
    obs.location = .movedOldAbsent := by
  unfold classify at hrel
  cases hv : obs.journalValid <;> simp [hv] at hrel
  cases hstop : obs.controllerStopped <;> simp [hstop] at hrel
  cases hpend : obs.pendingManagedUpdate <;> simp [hpend] at hrel
  cases hi : obs.intent <;> simp [hi] at hrel
  · cases ha : obs.anchors <;> simp [ha] at hrel
    all_goals
      cases hb : obs.binding <;> simp [hb] at hrel
      all_goals
        cases hl : obs.location
        · cases hinc : obs.incrementsSafe <;> cases hsz : obs.bindingSizeSafe <;>
            by_cases hseq : obs.journalDispatchSeq < obs.bindingDispatchSeq <;>
            simp [hl, hinc, hsz, hseq] at hrel
        · rfl
        · cases hinc : obs.incrementsSafe <;> cases hsz : obs.bindingSizeSafe <;>
            by_cases hseq : obs.journalDispatchSeq < obs.bindingDispatchSeq <;>
            simp [hl, hinc, hsz, hseq] at hrel
  · cases ha : obs.anchors <;> simp [ha] at hrel
    all_goals
      cases hb : obs.binding <;> simp [hb] at hrel
      all_goals
        cases hl : obs.location <;> cases hlw : obs.intentIsLostWitness <;>
          cases hinc : obs.incrementsSafe <;>
          cases hsz : obs.bindingSizeSafe <;>
          by_cases hseq : obs.journalDispatchSeq < obs.bindingDispatchSeq <;>
          simp [hl, hlw, hinc, hsz, hseq] at hrel
  · cases ha : obs.anchors <;> simp [ha] at hrel
    all_goals
      cases hb : obs.binding <;> simp [hb] at hrel
      all_goals
        cases hl : obs.location <;> cases hlw : obs.intentIsLostWitness <;>
          cases hsz : obs.bindingSizeSafe <;>
          by_cases hseq : obs.journalDispatchSeq < obs.bindingDispatchSeq <;>
          simp [hl, hlw, hsz, hseq] at hrel
  · cases ha : obs.anchors <;> simp [ha] at hrel
    all_goals
      cases hb : obs.binding <;> simp [hb] at hrel
      all_goals
        cases hsz : obs.bindingSizeSafe <;>
          by_cases hseq : obs.journalDispatchSeq < obs.bindingDispatchSeq <;>
          simp [hsz, hseq] at hrel
  · cases ha : obs.anchors <;> simp [ha] at hrel
    all_goals
      cases hb : obs.binding <;> simp [hb] at hrel
      all_goals
        cases hsz : obs.bindingSizeSafe <;>
          by_cases hseq : obs.journalDispatchSeq < obs.bindingDispatchSeq <;>
          simp [hsz, hseq] at hrel

theorem already_bound_and_delegated_never_mutate
    (obs : RebindObservation)
    (approval acked anchorsSynced bindingMatches writerMarked : Bool)
    (verifyOk : Option Bool)
    (h : classify obs = .alreadyBound ∨ classify obs = .useExistingAdopt ∨ classify obs = .useExistingDeviceRefresh) :
    isMutatingStep (decideStep obs approval acked anchorsSynced bindingMatches writerMarked verifyOk) = false := by
  unfold decideStep
  rcases h with h | h | h <;> simp [h, isMutatingStep]

theorem divergent_intent_halts
    (obs : RebindObservation)
    (approval acked anchorsSynced bindingMatches writerMarked : Bool)
    (verifyOk : Option Bool)
    (hd : obs.intent = .divergentOrCorrupt) :
    ∃ r, decideStep obs approval acked anchorsSynced bindingMatches writerMarked verifyOk = .refuse r := by
  have hcls : ∃ r, classify obs = .refuse r := by
    unfold classify
    cases hv : obs.journalValid
    · exact ⟨.journalInvalidOrUnsupported, by simp⟩
    · cases hstop : obs.controllerStopped
      · exact ⟨.controllerActiveOrPendingUpdate, by simp⟩
      · cases hpend : obs.pendingManagedUpdate
        · exact ⟨.intentDiverged, by simp [hd]⟩
        · exact ⟨.controllerActiveOrPendingUpdate, by simp⟩
  rcases hcls with ⟨r, hr⟩
  exact ⟨r, by simp [decideStep, hr]⟩

theorem anchors_durable_before_commit
    (obs : RebindObservation)
    (approval acked anchorsSynced bindingMatches writerMarked : Bool)
    (verifyOk : Option Bool)
    (h : decideStep obs approval acked anchorsSynced bindingMatches writerMarked verifyOk = .commitJournal) :
    obs.intent = .matchingPreCommit ∧ anchorsSynced = true := by
  unfold decideStep at h
  cases hcls : classify obs <;> simp [hcls] at h
  all_goals
    cases approval <;> simp at h
    split at h
    · cases h
    · cases hi : obs.intent <;> cases anchorsSynced <;> cases bindingMatches <;>
        cases writerMarked <;> rcases verifyOk with _ | b <;>
        (try cases b) <;> simp [hi] at h ⊢

theorem journal_commit_exactly_once
    (obs : RebindObservation)
    (approval acked anchorsSynced bindingMatches writerMarked : Bool)
    (verifyOk : Option Bool)
    (hcommitted : obs.intent = .matchingCommitted ∨ obs.intent = .matchingPublishedUnmarked ∨ obs.intent = .matchingFullyPublished) :
    decideStep obs approval acked anchorsSynced bindingMatches writerMarked verifyOk ≠ .commitJournal := by
  intro hEq
  have hpre := anchors_durable_before_commit obs approval acked anchorsSynced bindingMatches writerMarked verifyOk hEq
  rcases hcommitted with hc | hc | hc <;> rw [hc] at hpre <;> cases hpre.1

theorem binding_precedes_writer_marker
    (obs : RebindObservation)
    (approval acked anchorsSynced bindingMatches writerMarked : Bool)
    (verifyOk : Option Bool)
    (h : decideStep obs approval acked anchorsSynced bindingMatches writerMarked verifyOk = .markWriter) :
    bindingMatches = true ∧ (obs.intent = .matchingCommitted ∨ obs.intent = .matchingPublishedUnmarked) := by
  unfold decideStep at h
  cases hcls : classify obs <;> simp [hcls] at h
  all_goals
    cases approval <;> simp at h
    split at h
    · cases h
    · cases hi : obs.intent <;> cases anchorsSynced <;> cases bindingMatches <;>
        cases writerMarked <;> rcases verifyOk with _ | b <;>
        (try cases b) <;> simp [hi] at h ⊢

theorem ordinary_unpaused_writer_fenced_at_all_supported_states
    (s : ProtocolState)
    (hsup : supportedState s = true) :
    ordinaryUnpausedWriterCanDispatch s = false := by
  rcases s with ⟨phase, paused, committed, anchors, intent, bp, wm, ver, lw⟩
  cases phase <;> cases paused <;> cases bp <;>
    simp [supportedState, ordinaryUnpausedWriterCanDispatch] at hsup ⊢

theorem protocol_step_preserves_supported_and_decreases_rank
    (s s' : ProtocolState)
    (approval acked verifyOk : Bool)
    (hsup : supportedState s = true)
    (hnotdone : s.phase ≠ .complete)
    (hstep : protocolStep s approval acked verifyOk = .advanced s') :
    supportedState s' = true ∧ progressRank s'.phase < progressRank s.phase := by
  unfold protocolStep at hstep
  simp [hsup] at hstep
  cases hp : s.phase <;> simp [hp] at hnotdone hstep
  all_goals
    cases approval <;> simp at hstep
    cases hlw : s.lostWitness <;> cases acked <;> simp [hlw] at hstep
    all_goals
      try (cases verifyOk <;> simp at hstep)
      subst hstep
      simp_all [supportedState, progressRank]

theorem verification_failure_is_uncertain
    (s : ProtocolState) (acked : Bool)
    (hsup : supportedState s = true)
    (hmarked : s.phase = .writerMarked)
    (hauth : s.lostWitness = false ∨ acked = true) :
    protocolStep s true acked false = .outcomeUncertain := by
  unfold protocolStep
  rcases hauth with hlw | hack
  · simp [hsup, hmarked, hlw]
  · simp [hsup, hmarked, hack]

theorem supported_ready_reaches_complete_in_five_steps
    (paused anchors lw : Bool) :
    let s0 : ProtocolState := {
      phase := .readyToStage,
      journalPaused := paused,
      journalCommitted := false,
      anchorsDurable := anchors,
      intentDurable := false,
      bindingPublished := false,
      writerMarked := false,
      verified := false,
      lostWitness := lw
    }
    ∃ s1 s2 s3 s4 s5,
      protocolStep s0 true true true = .advanced s1 ∧
      protocolStep s1 true true true = .advanced s2 ∧
      protocolStep s2 true true true = .advanced s3 ∧
      protocolStep s3 true true true = .advanced s4 ∧
      protocolStep s4 true true true = .advanced s5 ∧
      s5.phase = .complete ∧
      s5.journalPaused = true ∧
      s5.journalCommitted = true ∧
      s5.bindingPublished = true ∧
      s5.writerMarked = true ∧
      s5.verified = true ∧
      s5.intentDurable = false := by
  let s1 : ProtocolState := {
    phase := .intentPreCommit, journalPaused := paused, journalCommitted := false,
    anchorsDurable := true, intentDurable := true, bindingPublished := false,
    writerMarked := false, verified := false, lostWitness := lw
  }
  let s2 : ProtocolState := { s1 with phase := .journalCommitted, journalPaused := true, journalCommitted := true }
  let s3 : ProtocolState := { s2 with phase := .bindingPublished, bindingPublished := true }
  let s4 : ProtocolState := { s3 with phase := .writerMarked, writerMarked := true }
  let s5 : ProtocolState := { s4 with phase := .complete, intentDurable := false, verified := true }
  exact ⟨s1, s2, s3, s4, s5,
    by cases lw <;> rfl,
    by cases lw <;> rfl,
    by cases lw <;> rfl,
    by cases lw <;> rfl,
    by cases lw <;> rfl,
    rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

end Agmi.Rebind
