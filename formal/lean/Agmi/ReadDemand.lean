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

end Agmi.ReadDemand
