import Agmi.Fairness
import Agmi.Lifecycle

namespace Agmi.StoreControl

open Agmi.Fairness (I64 i64ToInt)
open Agmi.Lifecycle (Shift)

def classifyAnchorShift (writer admission : Option Bool) : Shift :=
  if writer ≠ some true ∧ admission ≠ some true then .exact
  else if writer = some false ∨ admission = some false then .partialRefresh
  else .uniform

structure LaneGate where
  device : I64
  liveDevice : I64
  inodeMatches : Bool
  deriving DecidableEq, Repr

structure LaneShiftInput where
  answer : LaneGate
  judge : LaneGate
  mine : LaneGate
  stateValid : Bool
  shiftPermitted : Bool
  parentMatches : Bool
  bindingMatches : Bool
  anchorsMatch : Bool
  deriving DecidableEq, Repr

def classifyLaneShift (i : LaneShiftInput) : Shift :=
  if i.stateValid = true ∧ i.answer.inodeMatches = true ∧ i.judge.inodeMatches = true ∧
      i.mine.inodeMatches = true then
    if i.answer.device = i.answer.liveDevice ∧ i.judge.device = i.judge.liveDevice ∧
        i.mine.device = i.mine.liveDevice then .exact
    else if 0 ≤ i64ToInt i.answer.device ∧ 0 ≤ i64ToInt i.answer.liveDevice ∧
        i.shiftPermitted = true ∧ i.parentMatches = true ∧ i.bindingMatches = true ∧
        i.anchorsMatch = true ∧ i.judge.device = i.answer.device ∧
        i.mine.device = i.answer.device ∧ i.judge.liveDevice = i.answer.liveDevice ∧
        i.mine.liveDevice = i.answer.liveDevice then .uniform
    else .unsupported
  else .unsupported

def combineSourceShifts (lane anchor : Shift) (version : I64) : Shift :=
  if i64ToInt version < 4 then anchor
  else match lane, anchor with
    | .unsupported, _ | _, .unsupported => .unsupported
    | .exact, .exact => .exact
    | .uniform, .uniform => .uniform
    | _, _ => .partialRefresh

theorem exact_shift_preserved (writer admission : Option Bool) (lane : Shift) (version : I64) :
    combineSourceShifts lane (classifyAnchorShift writer admission) version = .exact ↔
      (writer ≠ some true ∧ admission ≠ some true) ∧ (i64ToInt version < 4 ∨ lane = .exact) := by
  have ha : classifyAnchorShift writer admission = .exact ↔
      writer ≠ some true ∧ admission ≠ some true := by
    unfold classifyAnchorShift
    split
    next h => exact iff_of_true rfl h
    next h => split <;> exact iff_of_false (by decide) h
  rw [← ha]
  generalize classifyAnchorShift writer admission = anchor
  by_cases hv : i64ToInt version < 4 <;> cases lane <;> cases anchor <;>
    simp [combineSourceShifts, hv]

theorem uniform_shift_symmetric (lane anchor : Shift) (version : I64) (h : 4 ≤ i64ToInt version) :
    combineSourceShifts lane anchor version = combineSourceShifts anchor lane version ∧
    (combineSourceShifts lane anchor version = .uniform ↔ lane = .uniform ∧ anchor = .uniform) := by
  have hv : ¬ i64ToInt version < 4 := by omega
  cases lane <;> cases anchor <;> simp [combineSourceShifts, hv]

theorem partial_refresh_absorbs_supported (s : Shift) (version : I64) (h : 4 ≤ i64ToInt version)
    (hs : s ≠ .unsupported) :
    combineSourceShifts .partialRefresh s version = .partialRefresh ∧
    combineSourceShifts s .partialRefresh version = .partialRefresh := by
  have hv : ¬ i64ToInt version < 4 := by omega
  cases s <;> simp_all [combineSourceShifts]

theorem unsupported_absorbs (s : Shift) (version : I64) (h : 4 ≤ i64ToInt version) :
    combineSourceShifts .unsupported s version = .unsupported ∧
    combineSourceShifts s .unsupported version = .unsupported := by
  have hv : ¬ i64ToInt version < 4 := by omega
  cases s <;> simp [combineSourceShifts, hv]

theorem uniform_lane_requires_continuity (i : LaneShiftInput) (h : classifyLaneShift i = .uniform) :
    i.stateValid = true ∧ i.answer.inodeMatches = true ∧ i.judge.inodeMatches = true ∧
    i.mine.inodeMatches = true ∧ i.shiftPermitted = true ∧ i.parentMatches = true ∧
    i.bindingMatches = true ∧ i.anchorsMatch = true ∧ i.answer.device ≠ i.answer.liveDevice ∧
    i.judge.device = i.answer.device ∧ i.mine.device = i.answer.device ∧
    i.judge.liveDevice = i.answer.liveDevice ∧ i.mine.liveDevice = i.answer.liveDevice := by
  unfold classifyLaneShift at h
  split at h <;> grind

structure LaneCasInput where
  revision : I64
  paused : Bool
  requested : Bool
  tokenMatches : Bool
  postCommitVerified : Bool
  deriving DecidableEq, Repr

inductive LaneCasOutcome where
  | invalidRevision
  | stale
  | noop
  | overflow
  | committed
  | commitUncertain
  deriving DecidableEq, Repr

structure LaneCasDecision where
  outcome : LaneCasOutcome
  revision : I64
  paused : Bool
  deriving DecidableEq, Repr

def decideLaneCas (i : LaneCasInput) : LaneCasDecision :=
  if i.revision.val < 2 ^ 63 then ⟨.invalidRevision, i.revision, i.paused⟩
  else if i.tokenMatches = false then ⟨.stale, i.revision, i.paused⟩
  else if i.paused = i.requested then
    ⟨if i.postCommitVerified then .noop else .commitUncertain, i.revision, i.paused⟩
  else if h : i.revision.val + 1 < 2 ^ 64 then
    ⟨if i.postCommitVerified then .committed else .commitUncertain,
      ⟨i.revision.val + 1, h⟩, i.requested⟩
  else ⟨.overflow, i.revision, i.paused⟩

theorem stale_token_no_mutation (i : LaneCasInput) (ht : i.tokenMatches = false) :
    (decideLaneCas i).revision = i.revision ∧ (decideLaneCas i).paused = i.paused ∧
    ((decideLaneCas i).outcome = .stale ∨ (decideLaneCas i).outcome = .invalidRevision) := by
  by_cases hv : i.revision.val < 2 ^ 63 <;> simp [decideLaneCas, hv, ht]

theorem noop_preserves_revision (i : LaneCasInput) (hv : 2 ^ 63 ≤ i.revision.val)
    (ht : i.tokenMatches = true) (hs : i.paused = i.requested) :
    decideLaneCas i = ⟨if i.postCommitVerified then .noop else .commitUncertain,
      i.revision, i.paused⟩ := by
  have hn : ¬ i.revision.val < 2 ^ 63 := by omega
  simp [decideLaneCas, hn, ht, hs]

theorem overflow_refuses_mutation (i : LaneCasInput) (hv : i.revision.val = 2 ^ 64 - 1)
    (ht : i.tokenMatches = true) (hc : i.paused ≠ i.requested) :
    decideLaneCas i = ⟨.overflow, i.revision, i.paused⟩ := by
  have hn : ¬ i.revision.val < 2 ^ 63 := by omega
  have ho : ¬ i.revision.val + 1 < 2 ^ 64 := by omega
  simp [decideLaneCas, hn, ht, hc, ho]

theorem committed_increments_once (i : LaneCasInput) (h : (decideLaneCas i).outcome = .committed) :
    i.tokenMatches = true ∧ i.postCommitVerified = true ∧ i.paused ≠ i.requested ∧
    (decideLaneCas i).paused = i.requested ∧
    i64ToInt (decideLaneCas i).revision = i64ToInt i.revision + 1 := by
  unfold decideLaneCas at h ⊢
  split at h
  · cases h
  rename_i hv
  rw [ite_eq_right hv]
  split at h
  · cases h
  rename_i ht
  rw [ite_eq_right ht]
  split at h
  · cases hp : i.postCommitVerified <;> simp [hp] at h
  rename_i hc
  rw [ite_eq_right hc]
  split at h
  · rename_i hr
    rw [dite_eq_left hr]
    have hp : i.postCommitVerified = true := by
      cases he : i.postCommitVerified
      · simp [he] at h
      · rfl
    refine ⟨by simpa using ht, hp, hc, rfl, ?_⟩
    simp only [i64ToInt]
    omega
  · cases h

structure SealRecord where
  source : I64
  target : Option I64
  exactKeys : Bool
  evidenceValid : Bool
  tokenMatches : Bool
  complete : Bool
  deriving DecidableEq, Repr

inductive SealObservation where
  | absent
  | unreadable
  | present (record : SealRecord)
  deriving DecidableEq, Repr

inductive SealAdmissibility where
  | absent
  | unreadable
  | invalid
  | tokenMismatch (complete : Bool)
  | recoverable (target : I64)
  deriving DecidableEq, Repr

def currentJournalFormat : Int := 5

def historicalTarget : I64 := ⟨2 ^ 63 + 3, by decide⟩

def sealTarget (s : SealRecord) : Option I64 :=
  if s.exactKeys && s.evidenceValid then
    match s.target with
    | none =>
      if i64ToInt s.source = 1 ∨ i64ToInt s.source = 2 then some historicalTarget else none
    | some t =>
      if (i64ToInt t = 4 ∨ i64ToInt t = currentJournalFormat) ∧
          1 ≤ i64ToInt s.source ∧ i64ToInt s.source ≤ currentJournalFormat then some t else none
  else none

def classifySealAdmissibility : SealObservation → SealAdmissibility
  | .absent => .absent
  | .unreadable => .unreadable
  | .present s =>
    match sealTarget s with
    | none => .invalid
    | some t => if s.tokenMatches then .recoverable t else .tokenMismatch s.complete

def blocksCleanup : SealAdmissibility → Bool
  | .absent | .tokenMismatch true => false
  | _ => true

theorem unreadable_seal_blocks_cleanup (obs : SealObservation) :
    classifySealAdmissibility .unreadable ≠ .absent ∧
    blocksCleanup (classifySealAdmissibility .unreadable) = true ∧
    (blocksCleanup (classifySealAdmissibility obs) = false ↔ obs = .absent ∨
      ∃ s, obs = .present s ∧ (sealTarget s).isSome = true ∧
        s.tokenMatches = false ∧ s.complete = true) := by
  refine ⟨by decide, rfl, ?_⟩
  cases obs with
  | absent => simp [classifySealAdmissibility, blocksCleanup]
  | unreadable => simp [classifySealAdmissibility, blocksCleanup]
  | present s =>
    cases h : sealTarget s <;> cases ht : s.tokenMatches <;> cases hc : s.complete <;>
      simp [classifySealAdmissibility, h, ht, hc, blocksCleanup]

theorem mismatched_token_never_recovers (s : SealRecord) (ht : s.tokenMatches = false) (t : I64) :
    classifySealAdmissibility (.present s) ≠ .recoverable t := by
  cases h : sealTarget s <;> simp [classifySealAdmissibility, h, ht]

theorem historical_seal_restricted (s : SealRecord) (ht : s.target = none) (t : I64) :
    classifySealAdmissibility (.present s) = .recoverable t ↔
      s.exactKeys = true ∧ s.evidenceValid = true ∧ s.tokenMatches = true ∧
      (i64ToInt s.source = 1 ∨ i64ToInt s.source = 2) ∧ t = historicalTarget := by
  simp only [classifySealAdmissibility, sealTarget, ht, Bool.and_eq_true]
  grind

end Agmi.StoreControl
