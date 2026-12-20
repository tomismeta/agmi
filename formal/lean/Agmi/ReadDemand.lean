namespace Agmi.ReadDemand

abbrev U64 := Fin (2 ^ 64)
abbrev U8 := Fin 256

inductive Urgency where
  | blocking
  | targeted
  | discovery
  | background
  deriving DecidableEq, Repr

structure ReadDemand where
  floor : U64
  serviceAt : U64
  latestStart : U64
  validBefore : Option U64
  urgency : Urgency
  group : U8
  «class» : U8
  deriving DecidableEq, Repr

structure Admission where
  current : Bool
  joinable : Bool
  slotFree : Bool
  pressureUntil : U64
  probeRequired : Bool
  probeFree : Bool
  reconsiderAt : U64
  deriving DecidableEq, Repr

inductive Plan where
  | dispatch
  | join
  | deferUntil (tick : U64)
  | probe
  deriving DecidableEq, Repr

def invalid (now : U64) (d : ReadDemand) (a : Admission) : Bool :=
  !a.current || decide (3 ≤ d.group.val) || decide (6 ≤ d.class.val) ||
    d.validBefore.any (fun c => decide (c ≤ now))

def due (d : ReadDemand) : U64 := max d.floor d.serviceAt

def admitRead (now : U64) (d : ReadDemand) (a : Admission) : Plan :=
  if invalid now d a then .deferUntil a.reconsiderAt
  else if now < due d then .deferUntil (due d)
  else if a.joinable then .join
  else if now < a.pressureUntil then .deferUntil a.pressureUntil
  else if a.slotFree = false ∨ (a.probeRequired = true ∧ a.probeFree = false) then
    .deferUntil a.reconsiderAt
  else if a.probeRequired then .probe
  else .dispatch

def Live (p : Plan) : Prop := p = .dispatch ∨ p = .join ∨ p = .probe

private theorem valid_iff (now : U64) (d : ReadDemand) (a : Admission) :
    invalid now d a = false ↔
      a.current = true ∧ d.group.val < 3 ∧ d.class.val < 6 ∧
      ∀ c, d.validBefore = some c → now < c := by
  cases h : d.validBefore <;> simp [invalid, h, Nat.not_le, Fin.not_le, and_assoc]

private theorem live_gates (now : U64) (d : ReadDemand) (a : Admission)
    (h : Live (admitRead now d a)) : invalid now d a = false ∧ due d ≤ now := by
  unfold admitRead at h
  split at h
  · simp [Live] at h
  next hv =>
    split at h
    · simp [Live] at h
    next hd => exact ⟨by simpa using hv, Fin.not_lt.mp hd⟩

theorem live_requires_current (now : U64) (d : ReadDemand) (a : Admission)
    (h : Live (admitRead now d a)) :
    a.current = true ∧ d.group.val < 3 ∧ d.class.val < 6 ∧
      ∀ c, d.validBefore = some c → now < c :=
  (valid_iff now d a).mp (live_gates now d a h).1

theorem live_respects_floor (now : U64) (d : ReadDemand) (a : Admission)
    (h : Live (admitRead now d a)) : d.floor ≤ now ∧ d.serviceAt ≤ now := by
  have hd := (live_gates now d a h).2
  simp only [due, Fin.le_def, Fin.val_max] at hd ⊢
  omega

theorem join_requires_joinable_guard (now : U64) (d : ReadDemand) (a : Admission) :
    admitRead now d a = .join ↔
      (a.current = true ∧ d.group.val < 3 ∧ d.class.val < 6 ∧
        ∀ c, d.validBefore = some c → now < c) ∧
      due d ≤ now ∧ a.joinable = true := by
  rw [← valid_iff, ← Fin.not_lt]
  unfold admitRead
  grind

theorem probe_requires_exclusivity (now : U64) (d : ReadDemand) (a : Admission)
    (h : admitRead now d a = .probe) :
    a.joinable = false ∧ a.slotFree = true ∧ a.probeRequired = true ∧
      a.probeFree = true ∧ a.pressureUntil ≤ now := by
  rw [← Fin.not_lt]
  unfold admitRead at h
  grind

theorem dispatch_excludes_probe (now : U64) (d : ReadDemand) (a : Admission)
    (h : admitRead now d a = .dispatch) :
    a.joinable = false ∧ a.slotFree = true ∧ a.probeRequired = false ∧
      a.pressureUntil ≤ now := by
  rw [← Fin.not_lt]
  unfold admitRead at h
  grind

theorem future_gate_defers (now : U64) (d : ReadDemand) (a : Admission) :
    let plan := admitRead now d a
    (invalid now d a = true → plan = .deferUntil a.reconsiderAt) ∧
    (invalid now d a = false → now < due d → plan = .deferUntil (due d)) ∧
    (invalid now d a = false → due d ≤ now → a.joinable = false →
      now < a.pressureUntil → plan = .deferUntil a.pressureUntil) ∧
    (invalid now d a = false → due d ≤ now → a.joinable = false →
      a.pressureUntil ≤ now → (a.slotFree = false ∨ (a.probeRequired = true ∧ a.probeFree = false)) →
      plan = .deferUntil a.reconsiderAt) := by
  dsimp [admitRead]
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro hi; simp [hi]
  · intro hv hd; simp [hv, hd]
  · intro hv hd hj hp; simp [hv, Fin.not_lt.mpr hd, hj, hp]
  · intro hv hd hj hp hb; simp [hv, Fin.not_lt.mpr hd, hj, Fin.not_lt.mpr hp, hb]

def bits (x : U8) : BitVec 8 := ⟨x⟩

def fairCommitMask (mask : U8) (winner : Option U8) (resetMask : U8) (committed : Bool) : U8 :=
  match winner with
  | some w =>
    if committed = true ∧ w.val < 3 then
      ((bits mask &&& ~~~(bits resetMask &&& 7#8)) ||| (1#8 <<< w.val)).toFin
    else mask
  | none => mask

private theorem winner_bit (w : U8) (hw : w.val < 3) (i : Nat) :
    (1#8 <<< w.val).getLsbD i = decide (i = w.val) := by
  apply Bool.eq_iff_iff.mpr
  simp [BitVec.getLsbD_shiftLeft, BitVec.getLsbD_one]
  omega

private theorem bits_toFin (x : BitVec 8) : bits x.toFin = x := rfl

theorem fair_commit_mask (mask : U8) (winner : Option U8) (resetMask : U8) (committed : Bool) :
    let next := fairCommitMask mask winner resetMask committed
    match winner with
    | none => next = mask
    | some w =>
      if committed = true ∧ w.val < 3 then
        (bits next).getLsbD w.val = true ∧
        ∀ i : Fin 8, i.val ≠ w.val → (bits next).getLsbD i.val =
          if (bits resetMask &&& 7#8).getLsbD i.val then false else (bits mask).getLsbD i.val
      else next = mask := by
  cases winner with
  | none => rfl
  | some w =>
    dsimp [fairCommitMask]
    split
    next h =>
      constructor
      · rw [bits_toFin, BitVec.getLsbD_or, winner_bit w h.2]
        simp
      · intro i hi
        rw [bits_toFin, BitVec.getLsbD_or, winner_bit w h.2]
        rw [BitVec.getLsbD_and, BitVec.getLsbD_not]
        have h8 := i.isLt
        grind
    · rfl

structure HistoryInput where
  observedOpen : Bool
  settlementOpen : Bool
  historical : Bool
  nonblocking : Bool
  capacity : Bool
  trusted : Bool
  bindingCurrent : Bool
  automatic : Bool
  lastSuccessS : Int
  nowS : Int
  repeats : U8
  deriving DecidableEq, Repr

def historyTier1Seconds : Int := 300
def historyTier2Seconds : Int := 900
def historyTier3Seconds : Int := 1800

def i64Min : Int := -(2 ^ 63 : Int)
def i64Max : Int := (2 ^ 63 : Int) - 1

private def i64SatAdd (a b : Int) : Int :=
  max i64Min (min i64Max (a + b))

abbrev HistoryEligible (input : HistoryInput) : Prop :=
  input.observedOpen = true ∧ input.settlementOpen = true ∧ input.historical = true ∧
  input.nonblocking = true ∧ input.capacity = true ∧ input.trusted = true ∧
  input.bindingCurrent = true ∧ input.automatic = true ∧
  0 ≤ input.lastSuccessS ∧ input.lastSuccessS ≤ input.nowS ∧ input.repeats.val > 0

def historyElectiveDeadline (input : HistoryInput) : Option Int :=
  if HistoryEligible input then
    let interval := if input.repeats.val = 1 then historyTier1Seconds
      else if input.repeats.val = 2 then historyTier2Seconds
      else historyTier3Seconds
    some (i64SatAdd (i64SatAdd input.lastSuccessS interval) 1)
  else none

theorem history_requires_all_guards (input : HistoryInput) :
    ((historyElectiveDeadline input).isSome = true ↔ HistoryEligible input) ∧
    (∀ due, historyElectiveDeadline input = some due → HistoryEligible input) := by
  unfold historyElectiveDeadline
  split
  next h => exact ⟨⟨fun _ => h, fun _ => rfl⟩, fun _ _ => h⟩
  next h => simp [h]

theorem history_tiers_exact (input : HistoryInput) :
    let result := historyElectiveDeadline input
    (HistoryEligible input →
      (input.repeats.val = 1 → result = some (min i64Max (input.lastSuccessS + 300 + 1))) ∧
      (input.repeats.val = 2 → result = some (min i64Max (input.lastSuccessS + 900 + 1))) ∧
      (input.repeats.val ≥ 3 → result = some (min i64Max (input.lastSuccessS + 1800 + 1)))) ∧
    (¬ HistoryEligible input → result = none) := by
  dsimp only [historyElectiveDeadline, historyTier1Seconds, historyTier2Seconds, historyTier3Seconds]
  constructor
  · intro h
    rw [ite_eq_left h]
    obtain ⟨_, _, _, _, _, _, _, _, hlast, _, _⟩ := h
    have sat (t : Int) (ht : 0 ≤ t) :
        i64SatAdd (i64SatAdd input.lastSuccessS t) 1 = min i64Max (input.lastSuccessS + t + 1) := by
      unfold i64SatAdd i64Min i64Max
      omega
    refine ⟨?_, ?_, ?_⟩
    · intro h1
      rw [ite_eq_left h1, sat 300 (by decide)]
    · intro h2
      rw [ite_eq_right (show input.repeats.val ≠ 1 by omega), ite_eq_left h2, sat 900 (by decide)]
    · intro h3
      rw [ite_eq_right (show input.repeats.val ≠ 1 by omega),
        ite_eq_right (show input.repeats.val ≠ 2 by omega), sat 1800 (by decide)]
  · intro h
    rw [ite_eq_right h]

structure IdlePollInput where
  now : U64
  base : U64
  grantUntil : U64
  evidenceUntil : U64
  current : Bool
  eligible : Bool
  invalidated : Bool
  deriving DecidableEq, Repr

structure IdlePollView where
  due : U64
  scheduled : Bool
  expired : Bool
  deriving DecidableEq, Repr

def evalIdlePoll (input : IdlePollInput) : IdlePollView :=
  let scheduled := input.current && input.eligible && !input.invalidated &&
    decide (input.grantUntil > input.now) && decide (input.grantUntil > input.base)
  { due := if scheduled then input.grantUntil else input.base
    scheduled := scheduled
    expired := decide (input.now ≥ input.evidenceUntil) }

def applyCausalWake (floor due wake : U64) : U64 :=
  max floor (min due wake)

theorem grant_requires_live_eligibility (input : IdlePollInput) :
    (evalIdlePoll input).scheduled = true ↔
      input.current = true ∧ input.eligible = true ∧ input.invalidated = false ∧
      input.grantUntil > input.now ∧ input.grantUntil > input.base := by
  simp [evalIdlePoll, and_assoc]

theorem grant_never_renews_evidence (input : IdlePollInput) :
    let view := evalIdlePoll input
    (view.expired = true ↔ input.now ≥ input.evidenceUntil) ∧
    view.due = (if view.scheduled then input.grantUntil else input.base) := by
  constructor
  · simp [evalIdlePoll]
  · rfl

theorem wake_cannot_lower_floor (floor due wake : U64) :
    floor ≤ applyCausalWake floor due wake ∧
    applyCausalWake floor due wake ≤ max floor due := by
  simp only [applyCausalWake, Fin.le_def, Fin.val_max, Fin.val_min]
  omega

end Agmi.ReadDemand
