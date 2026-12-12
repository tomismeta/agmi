namespace Agmi.AnswerLoop

abbrev U64 := Fin (2 ^ 64)
abbrev U8 := Fin 256

def u64Bound : Nat := 2 ^ 64

def u64AddChecked (a b : U64) : Option U64 :=
  let s := a.val + b.val
  if h : s < u64Bound then
    some ⟨s, h⟩
  else
    none

def u64SubChecked (a b : U64) : Option U64 :=
  if _h : b.val ≤ a.val then
    some ⟨a.val - b.val, Nat.lt_of_le_of_lt (Nat.sub_le _ _) a.isLt⟩
  else
    none

def u64SubSat (a b : U64) : U64 :=
  ⟨a.val - b.val, Nat.lt_of_le_of_lt (Nat.sub_le _ _) a.isLt⟩

def u64Min (a b : U64) : U64 :=
  if a.val ≤ b.val then a else b

def boolToU64 (b : Bool) : U64 :=
  if b then ⟨1, by decide⟩ else ⟨0, by decide⟩

inductive Stage where
  | pitch
  | sharpen
  | select
  deriving DecidableEq, Repr

inductive Exec where
  | reserved
  | notStarted
  | completed
  | unknown
  deriving DecidableEq, Repr

inductive Order where
  | incumbentFirst
  | challengerFirst
  deriving DecidableEq, Repr

inductive Pick where
  | a
  | b
  | tie
  deriving DecidableEq, Repr

inductive Reason where
  | strongerMechanism
  | betterConstraintFit
  | higherOriginality
  | clearerPrecision
  | tieEquivalent
  | challengerRegression
  | insufficientEvidence
  deriving DecidableEq, Repr

structure Verdict where
  order : Order
  pick : Pick
  reason : Reason
  gradeA : U8
  gradeB : U8
  rulesA : Bool
  rulesB : Bool
  strict : Bool
  deriving DecidableEq, Repr

inductive Ruling where
  | promote (reason : Reason)
  | disqualify
  | keep (reason : Reason)
  | tie
  | contradictory
  | rules
  | noImprovement
  | lower
  deriving DecidableEq, Repr

structure Exposure where
  runCap : U64
  workCap : U64
  runUsed : U64
  workUsed : U64
  deriving DecidableEq, Repr

structure Progress where
  reserved : Bool
  unknown : Bool
  expired : Bool
  incumbent : Bool
  challenger : Bool
  selectNotStarted : Bool
  pitchNotStarted : Bool
  sharpenNotStarted : Bool
  pitches : U8
  pitchLimit : U8
  sharpens : U8
  sharpenLimit : U8
  exposure : Exposure
  deriving DecidableEq, Repr

inductive Stop where
  | planCompleted
  | budgetHeadroomExhausted
  | deadlineReachedWithIncumbent
  | incumbentKeptAfterSlotUnknown
  | prelaunchStoppedSelect
  | prelaunchStoppedAdditionalPitches
  | prelaunchStoppedSharpen
  | noValidCandidate
  | abortedBudget
  | abortedDeadline
  | abortedUnknown
  | abortedPrelaunch
  deriving DecidableEq, Repr

inductive Directive where
  | wait
  | run (stage : Stage)
  | commit (stop : Stop)
  | close (stop : Stop)
  deriving DecidableEq, Repr

structure Allowance where
  approved : U64
  spent : U64
  deriving DecidableEq, Repr

def isTieReason (r : Reason) : Bool :=
  match r with
  | Reason.tieEquivalent | Reason.insufficientEvidence => true
  | _ => false

def incumbentGrade (v : Verdict) : U8 :=
  match v.order with
  | Order.incumbentFirst => v.gradeA
  | Order.challengerFirst => v.gradeB

def challengerGrade (v : Verdict) : U8 :=
  match v.order with
  | Order.incumbentFirst => v.gradeB
  | Order.challengerFirst => v.gradeA

def incumbentRules (v : Verdict) : Bool :=
  match v.order with
  | Order.incumbentFirst => v.rulesA
  | Order.challengerFirst => v.rulesB

def challengerRules (v : Verdict) : Bool :=
  match v.order with
  | Order.incumbentFirst => v.rulesB
  | Order.challengerFirst => v.rulesA

def picksChallenger (v : Verdict) : Bool :=
  match v.order, v.pick with
  | Order.incumbentFirst, Pick.b => true
  | Order.challengerFirst, Pick.a => true
  | _, _ => false

def swapVerdict (v : Verdict) : Verdict :=
  {
    order := match v.order with
      | Order.incumbentFirst => Order.challengerFirst
      | Order.challengerFirst => Order.incumbentFirst
    pick := match v.pick with
      | Pick.a => Pick.b
      | Pick.b => Pick.a
      | Pick.tie => Pick.tie
    reason := v.reason
    gradeA := v.gradeB
    gradeB := v.gradeA
    rulesA := v.rulesB
    rulesB := v.rulesA
    strict := v.strict
  }

def resolveVerdict (v : Verdict) : Ruling :=
  let reasonIsTie := isTieReason v.reason
  let incG := incumbentGrade v
  let chalG := challengerGrade v
  let incR := incumbentRules v
  let chalR := challengerRules v
  let picksChal := picksChallenger v
  if !incR then
    if picksChal && !reasonIsTie && chalR then
      Ruling.promote v.reason
    else
      Ruling.disqualify
  else if v.pick == Pick.tie then
    Ruling.tie
  else if reasonIsTie then
    Ruling.contradictory
  else if !picksChal then
    Ruling.keep v.reason
  else if !chalR then
    Ruling.rules
  else if v.strict && decide (chalG.val ≤ incG.val) && !(decide (incG.val ≥ 2) && decide (chalG.val = incG.val)) then
    Ruling.noImprovement
  else if decide (chalG.val < incG.val) then
    Ruling.lower
  else
    Ruling.promote v.reason

def eligible (valid slotVeto digestVeto : Bool) : Bool :=
  valid && !slotVeto && !digestVeto

def charged (exec : Exec) (launched : Bool) : Bool :=
  match exec with
  | Exec.completed => true
  | Exec.unknown => true
  | Exec.reserved => launched
  | Exec.notStarted => false

def remaining (x : Exposure) : U64 :=
  u64Min (u64SubSat x.runCap x.runUsed) (u64SubSat x.workCap x.workUsed)

def nextDirective (p : Progress) : Directive :=
  if p.reserved then
    Directive.wait
  else
    let rem := remaining p.exposure
    if p.unknown then
      if p.incumbent then
        Directive.commit Stop.incumbentKeptAfterSlotUnknown
      else
        Directive.close Stop.abortedUnknown
    else if p.expired then
      if p.incumbent then
        Directive.commit Stop.deadlineReachedWithIncumbent
      else
        Directive.close Stop.abortedDeadline
    else if p.selectNotStarted then
      if p.incumbent then
        Directive.commit Stop.prelaunchStoppedSelect
      else
        Directive.close Stop.abortedPrelaunch
    else if p.incumbent && p.challenger then
      if rem.val ≥ 1 then
        Directive.run Stage.select
      else
        Directive.commit Stop.budgetHeadroomExhausted
    else if p.pitches.val < p.pitchLimit.val then
      if p.pitchNotStarted then
        if p.incumbent then
          Directive.commit Stop.prelaunchStoppedAdditionalPitches
        else
          Directive.close Stop.abortedPrelaunch
      else if p.incumbent then
        if rem.val < 2 then
          Directive.commit Stop.budgetHeadroomExhausted
        else
          Directive.run Stage.pitch
      else if rem.val < 1 then
        Directive.close Stop.abortedBudget
      else
        Directive.run Stage.pitch
    else if !p.incumbent then
      Directive.close Stop.noValidCandidate
    else if p.sharpens.val < p.sharpenLimit.val then
      if p.sharpenNotStarted then
        Directive.commit Stop.prelaunchStoppedSharpen
      else if rem.val < 2 then
        Directive.commit Stop.budgetHeadroomExhausted
      else
        Directive.run Stage.sharpen
    else
      Directive.commit Stop.planCompleted

def clamp (slotNs wallNs monoNs : U64) : Option U64 :=
  let m := u64Min (u64Min slotNs wallNs) monoNs
  if m.val == 0 then
    none
  else
    some m

def approve (a : Allowance) (loopMax : U64) (comparison : Bool) : Bool :=
  match u64AddChecked loopMax (boolToU64 comparison), u64SubChecked a.approved a.spent with
  | some planned, some rem => decide (planned.val ≤ rem.val)
  | _, _ => false

def debit (a : Allowance) : Option Allowance :=
  if h : a.spent.val < a.approved.val then
    some {
      approved := a.approved
      spent := ⟨a.spent.val + 1, Nat.lt_of_le_of_lt (Nat.succ_le_of_lt h) a.approved.isLt⟩
    }
  else
    none

def debitTrace (a : Allowance) (steps : List Bool) : Option Allowance :=
  match steps with
  | [] => some a
  | charge :: rest =>
    if charge then
      match debit a with
      | some next => debitTrace next rest
      | none => none
    else
      debitTrace a rest

structure SlotRecord where
  exec : Exec
  launched : Bool
  deriving DecidableEq, Repr

def reservedCount (slots : List SlotRecord) : Nat :=
  (slots.filter (fun s => s.exec == Exec.reserved)).length

def chargedCount (slots : List SlotRecord) : Nat :=
  (slots.filter (fun s => charged s.exec s.launched)).length

structure RunState where
  slots : List SlotRecord
  active : Option Bool
  paid : Nat
  hasUnknown : Bool
  deriving DecidableEq, Repr

def initRun : RunState :=
  { slots := [], active := none, paid := 0, hasUnknown := false }

inductive RunStep : RunState → RunState → Prop where
  | reserve (st : RunState) (p : Progress) (stage : Stage) :
      p.reserved = st.active.isSome →
      p.unknown = st.hasUnknown →
      nextDirective p = Directive.run stage →
      RunStep st {
        slots := { exec := Exec.reserved, launched := false } :: st.slots
        active := some false
        paid := st.paid
        hasUnknown := st.hasUnknown
      }
  | launch (rest : List SlotRecord) (paid : Nat) (hasUnknown : Bool) :
      RunStep
        { slots := { exec := Exec.reserved, launched := false } :: rest, active := some false, paid := paid, hasUnknown := hasUnknown }
        { slots := { exec := Exec.reserved, launched := true } :: rest, active := some true, paid := paid + 1, hasUnknown := hasUnknown }
  | finishNotStarted (rest : List SlotRecord) (paid : Nat) (hasUnknown : Bool) :
      RunStep
        { slots := { exec := Exec.reserved, launched := false } :: rest, active := some false, paid := paid, hasUnknown := hasUnknown }
        { slots := { exec := Exec.notStarted, launched := false } :: rest, active := none, paid := paid, hasUnknown := hasUnknown }
  | finishCompleted (rest : List SlotRecord) (paid : Nat) (hasUnknown : Bool) :
      RunStep
        { slots := { exec := Exec.reserved, launched := true } :: rest, active := some true, paid := paid, hasUnknown := hasUnknown }
        { slots := { exec := Exec.completed, launched := true } :: rest, active := none, paid := paid, hasUnknown := hasUnknown }
  | finishUnknown (rest : List SlotRecord) (paid : Nat) (hasUnknown : Bool) :
      RunStep
        { slots := { exec := Exec.reserved, launched := true } :: rest, active := some true, paid := paid, hasUnknown := hasUnknown }
        { slots := { exec := Exec.unknown, launched := true } :: rest, active := none, paid := paid, hasUnknown := true }

inductive RunReachable : RunState → Prop where
  | init : RunReachable initRun
  | step {s1 s2 : RunState} : RunReachable s1 → RunStep s1 s2 → RunReachable s2

private theorem run_directive_not_reserved
    (p : Progress) (stage : Stage)
    (h : nextDirective p = Directive.run stage) :
    p.reserved = false := by
  cases hRes : p.reserved with
  | false => rfl
  | true =>
    simp [nextDirective, hRes] at h

private theorem run_state_invariant
    (st : RunState) (hReach : RunReachable st) :
    reservedCount st.slots = (if st.active.isSome then 1 else 0) ∧
    st.paid = chargedCount st.slots := by
  induction hReach with
  | init =>
    simp [initRun, reservedCount, chargedCount]
  | @step s1 _ _ hStep ih =>
    cases hStep with
    | reserve _ p stage hRes _ hDir =>
      have hNotRes : p.reserved = false := run_directive_not_reserved p stage hDir
      have hNone : s1.active.isSome = false := by rw [← hRes, hNotRes]
      have ⟨hRC, hPaid⟩ := ih
      simp only [hNone, Bool.false_eq_true, ↓reduceIte] at hRC
      refine ⟨?_, ?_⟩
      · unfold reservedCount at hRC ⊢
        simp [hRC]
      · unfold chargedCount at hPaid ⊢
        simp [charged, hPaid]
    | launch rest paid hasUnknown =>
      have ⟨hRC, hPaid⟩ := ih
      simp only [Option.isSome_some, ↓reduceIte, reservedCount, List.filter_cons,
        beq_self_eq_true, List.length_cons] at hRC ⊢
      simp only [chargedCount, List.filter_cons, charged] at hPaid ⊢
      refine ⟨hRC, ?_⟩
      simp [hPaid]
    | finishNotStarted rest paid hasUnknown =>
      have ⟨hRC, hPaid⟩ := ih
      simp only [Option.isSome_some, ↓reduceIte, reservedCount, List.filter_cons,
        beq_self_eq_true, List.length_cons] at hRC
      simp only [Option.isSome_none, Bool.false_eq_true, ↓reduceIte, reservedCount,
        List.filter_cons]
      have hRestZero : (List.filter (fun s : SlotRecord => s.exec == Exec.reserved) rest).length = 0 := by
        omega
      refine ⟨?_, ?_⟩
      · simp [hRestZero]
      · simp only [chargedCount, List.filter_cons, charged] at hPaid ⊢
        exact hPaid
    | finishCompleted rest paid hasUnknown =>
      have ⟨hRC, hPaid⟩ := ih
      simp only [Option.isSome_some, ↓reduceIte, reservedCount, List.filter_cons,
        beq_self_eq_true, List.length_cons] at hRC
      have hRestZero : (List.filter (fun s : SlotRecord => s.exec == Exec.reserved) rest).length = 0 := by
        omega
      refine ⟨?_, ?_⟩
      · simp [reservedCount, hRestZero]
      · simp only [chargedCount, List.filter_cons, charged] at hPaid ⊢
        exact hPaid
    | finishUnknown rest paid hasUnknown =>
      have ⟨hRC, hPaid⟩ := ih
      simp only [Option.isSome_some, ↓reduceIte, reservedCount, List.filter_cons,
        beq_self_eq_true, List.length_cons] at hRC
      have hRestZero : (List.filter (fun s : SlotRecord => s.exec == Exec.reserved) rest).length = 0 := by
        omega
      refine ⟨?_, ?_⟩
      · simp [reservedCount, hRestZero]
      · simp only [chargedCount, List.filter_cons, charged] at hPaid ⊢
        exact hPaid

theorem reservation_unique
    (st : RunState) (hReach : RunReachable st) :
    reservedCount st.slots ≤ 1 ∧
    ∀ p : Progress, p.reserved = true → nextDirective p = Directive.wait := by
  have ⟨hRC, _⟩ := run_state_invariant st hReach
  refine ⟨?_, ?_⟩
  · cases hA : st.active <;> simp [hA] at hRC <;> omega
  · intro p hRes
    simp [nextDirective, hRes]

theorem no_launch_at_zero_headroom
    (p : Progress) (hZero : (remaining p.exposure).val = 0) :
    ∀ stage : Stage, nextDirective p ≠ Directive.run stage := by
  intro stage
  unfold nextDirective
  cases hRes : p.reserved with
  | true => simp
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    cases hUnk : p.unknown with
    | true =>
      simp only [↓reduceIte]
      cases p.incumbent <;> simp
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases hExp : p.expired with
      | true =>
        simp only [↓reduceIte]
        cases p.incumbent <;> simp
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        cases hSelNS : p.selectNotStarted with
        | true =>
          simp only [↓reduceIte]
          cases p.incumbent <;> simp
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          cases hIC : (p.incumbent && p.challenger) with
          | true =>
            simp only [↓reduceIte]
            have hNotGe : ¬((remaining p.exposure).val ≥ 1) := by omega
            simp [hNotGe]
          | false =>
            simp only [Bool.false_eq_true, ↓reduceIte]
            by_cases hPitch : p.pitches.val < p.pitchLimit.val
            · simp only [hPitch, ↓reduceIte]
              cases hPNS : p.pitchNotStarted with
              | true =>
                simp only [↓reduceIte]
                cases p.incumbent <;> simp
              | false =>
                simp only [Bool.false_eq_true, ↓reduceIte]
                cases hInc : p.incumbent with
                | true =>
                  have hLt2 : (remaining p.exposure).val < 2 := by omega
                  simp [hLt2]
                | false =>
                  have hLt1 : (remaining p.exposure).val < 1 := by omega
                  simp [hLt1]
            · simp only [hPitch, ↓reduceIte]
              cases hInc : p.incumbent with
              | false => simp
              | true =>
                simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                by_cases hSh : p.sharpens.val < p.sharpenLimit.val
                · simp only [hSh, ↓reduceIte]
                  cases hSNS : p.sharpenNotStarted with
                  | true => simp
                  | false =>
                    simp only [Bool.false_eq_true, ↓reduceIte]
                    have hLt2 : (remaining p.exposure).val < 2 := by omega
                    simp [hLt2]
                · simp [hSh]

private theorem u64Min_le_left (a b : U64) : (u64Min a b).val ≤ a.val := by
  unfold u64Min; split <;> omega

private theorem u64Min_le_right (a b : U64) : (u64Min a b).val ≤ b.val := by
  unfold u64Min; split <;> omega

private theorem u64Min_eq_or (a b : U64) :
    (u64Min a b).val = a.val ∨ (u64Min a b).val = b.val := by
  unfold u64Min; split
  · exact Or.inl rfl
  · exact Or.inr rfl

theorem zero_deadline_no_launch
    (slotNs wallNs monoNs : U64) (p : Progress) :
    (clamp slotNs wallNs monoNs = none ↔ slotNs.val = 0 ∨ wallNs.val = 0 ∨ monoNs.val = 0) ∧
    (∀ m, clamp slotNs wallNs monoNs = some m →
      0 < m.val ∧ m.val ≤ slotNs.val ∧ m.val ≤ wallNs.val ∧ m.val ≤ monoNs.val) ∧
    (p.expired = true → ∀ stage : Stage, nextDirective p ≠ Directive.run stage) := by
  have h12L := u64Min_le_left slotNs wallNs
  have h12R := u64Min_le_right slotNs wallNs
  have h12Or := u64Min_eq_or slotNs wallNs
  have h3L := u64Min_le_left (u64Min slotNs wallNs) monoNs
  have h3R := u64Min_le_right (u64Min slotNs wallNs) monoNs
  have h3Or := u64Min_eq_or (u64Min slotNs wallNs) monoNs
  refine ⟨?_, ?_, ?_⟩
  · unfold clamp
    dsimp only
    by_cases hZ : (u64Min (u64Min slotNs wallNs) monoNs).val == 0
    · simp only [hZ, ↓reduceIte, true_iff]
      have hEq : (u64Min (u64Min slotNs wallNs) monoNs).val = 0 := eq_of_beq hZ
      rcases h3Or with hA | hB
      · rcases h12Or with hC | hD <;> omega
      · omega
    · simp only [hZ, Bool.false_eq_true, ↓reduceIte, reduceCtorEq, false_iff]
      have hNe : (u64Min (u64Min slotNs wallNs) monoNs).val ≠ 0 := by
        intro hEq
        exact hZ (beq_iff_eq.mpr hEq)
      omega
  · intro m hSome
    unfold clamp at hSome
    dsimp only at hSome
    split at hSome
    · cases hSome
    · rename_i hNz
      injection hSome with hEq
      subst hEq
      have hNe : (u64Min (u64Min slotNs wallNs) monoNs).val ≠ 0 := by
        intro hZ
        exact hNz (beq_iff_eq.mpr hZ)
      omega
  · intro hExp stage
    unfold nextDirective
    cases hRes : p.reserved with
    | true => simp
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases hUnk : p.unknown with
      | true =>
        simp only [↓reduceIte]
        cases p.incumbent <;> simp
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, hExp]
        cases p.incumbent <;> simp

theorem charge_exact :
    (∀ exec launched,
      charged exec launched = true ↔
        exec = Exec.completed ∨ exec = Exec.unknown ∨ (exec = Exec.reserved ∧ launched = true)) ∧
    (∀ st, RunReachable st → st.paid = chargedCount st.slots) := by
  refine ⟨?_, ?_⟩
  · intro exec launched
    cases exec <;> cases launched <;> simp [charged]
  · intro st hReach
    exact (run_state_invariant st hReach).2

theorem launch_to_unknown_conserves_charge
    (rest : List SlotRecord) (paid : Nat) (hasUnknown : Bool) :
    charged Exec.reserved true = true ∧
    charged Exec.unknown true = true ∧
    RunStep
      { slots := { exec := Exec.reserved, launched := true } :: rest, active := some true, paid := paid, hasUnknown := hasUnknown }
      { slots := { exec := Exec.unknown, launched := true } :: rest, active := none, paid := paid, hasUnknown := true } ∧
    chargedCount ({ exec := Exec.unknown, launched := true } :: rest) =
      chargedCount ({ exec := Exec.reserved, launched := true } :: rest) := by
  refine ⟨rfl, rfl, RunStep.finishUnknown rest paid hasUnknown, ?_⟩
  simp [chargedCount, charged]

theorem unknown_stops_inference
    (p : Progress) (hUnk : p.unknown = true) :
    ∀ stage : Stage, nextDirective p ≠ Directive.run stage := by
  intro stage
  unfold nextDirective
  cases hRes : p.reserved with
  | true => simp
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, hUnk]
    cases p.incumbent <;> simp

theorem unknown_only_verified_incumbent
    (p : Progress) (hNotRes : p.reserved = false) (hUnk : p.unknown = true) :
    (p.incumbent = true → nextDirective p = Directive.commit Stop.incumbentKeptAfterSlotUnknown) ∧
    (p.incumbent = false → nextDirective p = Directive.close Stop.abortedUnknown) := by
  refine ⟨?_, ?_⟩
  · intro hInc
    simp [nextDirective, hNotRes, hUnk, hInc]
  · intro hNoInc
    simp [nextDirective, hNotRes, hUnk, hNoInc]

theorem veto_excludes_winner
    (valid slotVeto digestVeto : Bool) :
    (eligible valid slotVeto digestVeto = true ↔
      valid = true ∧ slotVeto = false ∧ digestVeto = false) ∧
    ((valid = false ∨ slotVeto = true ∨ digestVeto = true) →
      eligible valid slotVeto digestVeto = false) := by
  cases valid <;> cases slotVeto <;> cases digestVeto <;> simp [eligible]

theorem swap_preserves_ruling (v : Verdict) :
    resolveVerdict (swapVerdict v) = resolveVerdict v := by
  cases v with
  | mk order pick reason gradeA gradeB rulesA rulesB strict =>
    cases order <;> cases pick <;> rfl

theorem rule_failure_overrides_grade
    (v : Verdict) (hIncFail : incumbentRules v = false) :
    (picksChallenger v = true ∧ isTieReason v.reason = false ∧ challengerRules v = true →
      resolveVerdict v = Ruling.promote v.reason) ∧
    (¬(picksChallenger v = true ∧ isTieReason v.reason = false ∧ challengerRules v = true) →
      resolveVerdict v = Ruling.disqualify) := by
  unfold resolveVerdict
  simp only [hIncFail, Bool.not_false, ↓reduceIte]
  refine ⟨?_, ?_⟩
  · intro ⟨hPick, hTie, hChalR⟩
    simp [hPick, hTie, hChalR]
  · intro hNot
    cases hP : picksChallenger v <;> cases hT : isTieReason v.reason <;> cases hC : challengerRules v
    all_goals simp_all

theorem equal_passing_promotes
    (v : Verdict)
    (hIncR : incumbentRules v = true)
    (hChalR : challengerRules v = true)
    (hPick : picksChallenger v = true)
    (hNotTie : isTieReason v.reason = false)
    (hEq : (challengerGrade v).val = (incumbentGrade v).val)
    (hPass : (incumbentGrade v).val ≥ 2) :
    resolveVerdict v = Ruling.promote v.reason := by
  have hNotPickTie : v.pick ≠ Pick.tie := by
    cases hO : v.order <;> cases hP : v.pick <;> simp [picksChallenger, hO, hP] at hPick ⊢
  have hBeqFalse : (v.pick == Pick.tie) = false := beq_false_of_ne hNotPickTie
  unfold resolveVerdict
  simp only [hIncR, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hBeqFalse,
    hNotTie, hPick, hChalR, hEq]
  have hGe : decide ((incumbentGrade v).val ≥ 2) = true := decide_eq_true hPass
  simp [hGe]

theorem strict_equal_low_keeps
    (v : Verdict)
    (hStrict : v.strict = true)
    (hIncR : incumbentRules v = true)
    (hChalR : challengerRules v = true)
    (hPick : picksChallenger v = true)
    (hNotTie : isTieReason v.reason = false)
    (hEq : (challengerGrade v).val = (incumbentGrade v).val)
    (hLow : (incumbentGrade v).val < 2) :
    resolveVerdict v = Ruling.noImprovement := by
  have hNotPickTie : v.pick ≠ Pick.tie := by
    cases hO : v.order <;> cases hP : v.pick <;> simp [picksChallenger, hO, hP] at hPick ⊢
  have hBeqFalse : (v.pick == Pick.tie) = false := beq_false_of_ne hNotPickTie
  unfold resolveVerdict
  simp only [hStrict, hIncR, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hBeqFalse,
    hNotTie, hPick, hChalR, hEq]
  have hNotGe : decide ((incumbentGrade v).val ≥ 2) = false := decide_eq_false (by omega)
  simp [hNotGe]

theorem lower_grade_blocked_if_incumbent_valid
    (v : Verdict)
    (hIncR : incumbentRules v = true)
    (hLower : (challengerGrade v).val < (incumbentGrade v).val) :
    ∀ r : Reason, resolveVerdict v ≠ Ruling.promote r := by
  intro r
  unfold resolveVerdict
  simp only [hIncR, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  cases hTie : (v.pick == Pick.tie) with
  | true => simp
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    cases hRTie : isTieReason v.reason with
    | true => simp
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases hPick : picksChallenger v with
      | false => simp
      | true =>
        simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        cases hChalR : challengerRules v with
        | false => simp
        | true =>
          simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          have hLe : decide ((challengerGrade v).val ≤ (incumbentGrade v).val) = true :=
            decide_eq_true (Nat.le_of_lt hLower)
          have hNe : decide ((challengerGrade v).val = (incumbentGrade v).val) = false :=
            decide_eq_false (by omega)
          have hLt : decide ((challengerGrade v).val < (incumbentGrade v).val) = true :=
            decide_eq_true hLower
          cases v.strict <;> simp [hLe, hNe, hLt]

theorem allowance_includes_comparison
    (a : Allowance) (loopMax : U64)
    (h : approve a loopMax true = true) :
    a.spent.val ≤ a.approved.val ∧
    loopMax.val + 1 ≤ a.approved.val - a.spent.val ∧
    approve a loopMax false = true := by
  unfold approve u64AddChecked u64SubChecked boolToU64 at h ⊢
  by_cases hAdd : loopMax.val + 1 < u64Bound
  · by_cases hSub : a.spent.val ≤ a.approved.val
    · simp only [↓reduceIte, hAdd, hSub, ↓reduceDIte] at h
      have hLe : loopMax.val + 1 ≤ a.approved.val - a.spent.val := of_decide_eq_true h
      have hAddZero : loopMax.val + 0 < u64Bound := by omega
      refine ⟨hSub, hLe, ?_⟩
      simp only [Bool.false_eq_true, ↓reduceIte, hAddZero, hSub, ↓reduceDIte]
      exact decide_eq_true (by omega)
    · simp only [↓reduceIte, hAdd, hSub, ↓reduceDIte] at h
      cases h
  · simp only [↓reduceIte, hAdd, ↓reduceDIte] at h
    cases h

theorem debit_step_bounded
    (a next : Allowance)
    (h : debit a = some next) :
    next.approved = a.approved ∧
    next.spent.val = a.spent.val + 1 ∧
    next.spent.val ≤ next.approved.val := by
  unfold debit at h
  split at h
  · rename_i hLt
    injection h with hEq
    subst hEq
    refine ⟨rfl, rfl, Nat.succ_le_of_lt hLt⟩
  · cases h

theorem debit_trace_bounded
    (steps : List Bool) (a final : Allowance)
    (hInit : a.spent.val ≤ a.approved.val)
    (hTrace : debitTrace a steps = some final) :
    final.approved = a.approved ∧
    final.spent.val ≤ final.approved.val ∧
    final.spent.val = a.spent.val + (steps.filter id).length := by
  induction steps generalizing a with
  | nil =>
    simp only [debitTrace] at hTrace
    injection hTrace with hEq
    subst hEq
    simp [hInit]
  | cons charge rest ih =>
    cases charge with
    | false =>
      simp only [debitTrace, Bool.false_eq_true, ↓reduceIte] at hTrace
      have ⟨hApp, hBound, hLen⟩ := ih a hInit hTrace
      refine ⟨hApp, hBound, ?_⟩
      simp [List.filter, hLen]
    | true =>
      simp only [debitTrace, ↓reduceIte] at hTrace
      cases hDeb : debit a with
      | none =>
        rw [hDeb] at hTrace
        cases hTrace
      | some next =>
        rw [hDeb] at hTrace
        have ⟨hNApp, hNSpent, hNBound⟩ := debit_step_bounded a next hDeb
        have ⟨hApp, hBound, hLen⟩ := ih next hNBound hTrace
        refine ⟨hApp.trans hNApp, hBound, ?_⟩
        simp only [List.filter, id_eq, List.length_cons]
        omega

end Agmi.AnswerLoop
