namespace Agmi.Fairness

abbrev U64 := Fin (2 ^ 64)
abbrev U32 := Fin (2 ^ 32)
abbrev U8 := Fin 256
abbrev I64 := Fin (2 ^ 64)

def i64Bias : Nat := 2 ^ 63

def i64ToInt (x : I64) : Int :=
  (x.val : Int) - (i64Bias : Int)

structure Bid where
  served : Bool
  remainingS : U64
  subsecNs : U32
  dueAt : I64
  deriving DecidableEq, Repr

structure Choice where
  winner : U8
  resetMask : U8
  deriving DecidableEq, Repr

structure Bids where
  b0 : Option Bid
  b1 : Option Bid
  b2 : Option Bid
  deriving DecidableEq, Repr

def slotBid (bids : Bids) (i : Fin 3) : Option Bid :=
  match i.val with
  | 0 => bids.b0
  | 1 => bids.b1
  | _ => bids.b2

def bidLt (a b : Bid) : Bool :=
  if a.remainingS.val != b.remainingS.val then
    decide (a.remainingS.val < b.remainingS.val)
  else if a.subsecNs.val != b.subsecNs.val then
    decide (a.subsecNs.val < b.subsecNs.val)
  else
    decide (a.dueAt.val < b.dueAt.val)

def bidLe (a : Bid) (ia : Fin 3) (b : Bid) (ib : Fin 3) : Prop :=
  a.remainingS.val < b.remainingS.val ∨
  (a.remainingS.val = b.remainingS.val ∧
    (a.subsecNs.val < b.subsecNs.val ∨
      (a.subsecNs.val = b.subsecNs.val ∧
        (i64ToInt a.dueAt < i64ToInt b.dueAt ∨
          (i64ToInt a.dueAt = i64ToInt b.dueAt ∧ ia.val ≤ ib.val)))))

def eligibleMask (bids : Bids) : U8 :=
  let n0 := if bids.b0.isSome then 1 else 0
  let n1 := if bids.b1.isSome then 2 else 0
  let n2 := if bids.b2.isSome then 4 else 0
  ⟨n0 + n1 + n2, by
    have h0 : n0 ≤ 1 := by dsimp [n0]; split <;> omega
    have h1 : n1 ≤ 2 := by dsimp [n1]; split <;> omega
    have h2 : n2 ≤ 4 := by dsimp [n2]; split <;> omega
    omega⟩

def hasUnserved (bids : Bids) : Bool :=
  let u0 := match bids.b0 with | some b => !b.served | none => false
  let u1 := match bids.b1 with | some b => !b.served | none => false
  let u2 := match bids.b2 with | some b => !b.served | none => false
  u0 || u1 || u2

def poolBid (ob : Option Bid) (unservedOnly : Bool) : Option Bid :=
  match ob with
  | none => none
  | some b => if unservedOnly && b.served then none else some b

def pickStep (cur : Option (U8 × Bid)) (idx : U8) (cand : Option Bid) : Option (U8 × Bid) :=
  match cand with
  | none => cur
  | some b =>
    match cur with
    | none => some (idx, b)
    | some (_, cb) => if bidLt b cb then some (idx, b) else cur

def choose (bids : Bids) : Option Choice :=
  let e := eligibleMask bids
  if e.val == 0 then
    none
  else
    let u := hasUnserved bids
    let resetMask : U8 := if u then ⟨0, by decide⟩ else e
    let s0 := pickStep none ⟨0, by decide⟩ (poolBid bids.b0 u)
    let s1 := pickStep s0 ⟨1, by decide⟩ (poolBid bids.b1 u)
    let s2 := pickStep s1 ⟨2, by decide⟩ (poolBid bids.b2 u)
    match s2 with
    | none => none
    | some (w, _) => some { winner := w, resetMask := resetMask }

def Consistent (m : Fin 3 → Bool) (bids : Bids) : Prop :=
  ∀ (i : Fin 3) (b : Bid), slotBid bids i = some b → b.served = m i

def applyMask (m : Fin 3 → Bool) (c : Choice) : Fin 3 → Bool :=
  fun i =>
    if i.val == c.winner.val then
      true
    else if Nat.testBit c.resetMask.val i.val then
      false
    else
      m i

inductive Step : (Fin 3 → Bool) → Bids → Bool → Option Choice → (Fin 3 → Bool) → Prop where
  | committed (m : Fin 3 → Bool) (bids : Bids) (c : Choice) :
      Consistent m bids →
      choose bids = some c →
      Step m bids true (some c) (applyMask m c)
  | failed (m : Fin 3 → Bool) (bids : Bids) (oc : Option Choice) :
      Consistent m bids →
      choose bids = oc →
      Step m bids false oc m

def otherUnserved (m : Fin 3 → Bool) (t : Fin 3) : Nat :=
  (if t ≠ ⟨0, by decide⟩ && !m ⟨0, by decide⟩ then 1 else 0) +
  (if t ≠ ⟨1, by decide⟩ && !m ⟨1, by decide⟩ then 1 else 0) +
  (if t ≠ ⟨2, by decide⟩ && !m ⟨2, by decide⟩ then 1 else 0)

def rank (m : Fin 3 → Bool) (t : Fin 3) : Nat :=
  (if m t then 2 else 0) + otherUnserved m t

private theorem fin3_elim {P : Fin 3 → Prop}
    (h0 : P ⟨0, by decide⟩) (h1 : P ⟨1, by decide⟩) (h2 : P ⟨2, by decide⟩) :
    ∀ i : Fin 3, P i := by
  intro ⟨v, hv⟩
  match v, hv with
  | 0, _ => exact h0
  | 1, _ => exact h1
  | 2, _ => exact h2

private theorem bidLt_iff (a b : Bid) :
    bidLt a b = true ↔
      a.remainingS.val < b.remainingS.val ∨
      (a.remainingS.val = b.remainingS.val ∧
        (a.subsecNs.val < b.subsecNs.val ∨
          (a.subsecNs.val = b.subsecNs.val ∧ i64ToInt a.dueAt < i64ToInt b.dueAt))) := by
  unfold bidLt i64ToInt
  by_cases h1 : a.remainingS.val = b.remainingS.val
  · simp only [h1, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
    by_cases h2 : a.subsecNs.val = b.subsecNs.val
    · simp only [h2, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, decide_eq_true_eq]
      constructor
      · intro h3
        exact Or.inr ⟨True.intro, Or.inr ⟨True.intro, by omega⟩⟩
      · intro h
        rcases h with hLt | ⟨_, hSub | ⟨_, hDue⟩⟩ <;> omega
    · have h2b : (a.subsecNs.val != b.subsecNs.val) = true := bne_iff_ne.mpr h2
      simp only [h2b, ↓reduceIte, decide_eq_true_eq]
      constructor
      · intro hSub
        exact Or.inr ⟨True.intro, Or.inl hSub⟩
      · intro h
        rcases h with hLt | ⟨_, hSub | ⟨hEq, _⟩⟩ <;> omega
  · have h1b : (a.remainingS.val != b.remainingS.val) = true := bne_iff_ne.mpr h1
    simp only [h1b, ↓reduceIte, decide_eq_true_eq]
    constructor
    · intro hLt
      exact Or.inl hLt
    · intro h
      rcases h with hLt | ⟨hEq, _⟩ <;> omega

private theorem bidLt_trans {a b c : Bid} (h1 : bidLt a b = true) (h2 : bidLt b c = true) :
    bidLt a c = true := by
  rw [bidLt_iff] at h1 h2 ⊢
  rcases h1 with ha1 | ⟨ha1, hb1 | ⟨hb1, hc1⟩⟩
  · rcases h2 with ha2 | ⟨ha2, _⟩
    · exact Or.inl (Nat.lt_trans ha1 ha2)
    · exact Or.inl (by omega)
  · rcases h2 with ha2 | ⟨ha2, hb2 | ⟨hb2, _⟩⟩
    · exact Or.inl (by omega)
    · exact Or.inr ⟨ha1.trans ha2, Or.inl (Nat.lt_trans hb1 hb2)⟩
    · exact Or.inr ⟨ha1.trans ha2, Or.inl (by omega)⟩
  · rcases h2 with ha2 | ⟨ha2, hb2 | ⟨hb2, hc2⟩⟩
    · exact Or.inl (by omega)
    · exact Or.inr ⟨ha1.trans ha2, Or.inl (by omega)⟩
    · exact Or.inr ⟨ha1.trans ha2, Or.inr ⟨hb1.trans hb2, Int.lt_trans hc1 hc2⟩⟩

private theorem bidLe_of_lt {a b : Bid} {ia ib : Fin 3} (h : bidLt a b = true) :
    bidLe a ia b ib := by
  rw [bidLt_iff] at h
  unfold bidLe
  rcases h with h1 | ⟨h1, h2 | ⟨h2, h3⟩⟩
  · exact Or.inl h1
  · exact Or.inr ⟨h1, Or.inl h2⟩
  · exact Or.inr ⟨h1, Or.inr ⟨h2, Or.inl h3⟩⟩

private theorem bidLe_of_not_lt {a b : Bid} {ia ib : Fin 3}
    (h : bidLt b a = false) (hIdx : ia.val ≤ ib.val) :
    bidLe a ia b ib := by
  have hNot : ¬(bidLt b a = true) := by simp [h]
  rw [bidLt_iff] at hNot
  unfold bidLe
  unfold i64ToInt at hNot ⊢
  by_cases h1 : a.remainingS.val < b.remainingS.val
  · exact Or.inl h1
  · have h1eq : a.remainingS.val = b.remainingS.val := by
      by_cases h1g : b.remainingS.val < a.remainingS.val
      · exact False.elim (hNot (Or.inl h1g))
      · omega
    refine Or.inr ⟨h1eq, ?_⟩
    by_cases h2 : a.subsecNs.val < b.subsecNs.val
    · exact Or.inl h2
    · have h2eq : a.subsecNs.val = b.subsecNs.val := by
        by_cases h2g : b.subsecNs.val < a.subsecNs.val
        · exact False.elim (hNot (Or.inr ⟨h1eq.symm, Or.inl h2g⟩))
        · omega
      refine Or.inr ⟨h2eq, ?_⟩
      by_cases h3 : (a.dueAt.val : Int) - (i64Bias : Int) < (b.dueAt.val : Int) - (i64Bias : Int)
      · exact Or.inl h3
      · have h3eq : (a.dueAt.val : Int) - (i64Bias : Int) = (b.dueAt.val : Int) - (i64Bias : Int) := by
          by_cases h3g : (b.dueAt.val : Int) - (i64Bias : Int) < (a.dueAt.val : Int) - (i64Bias : Int)
          · exact False.elim (hNot (Or.inr ⟨h1eq.symm, Or.inr ⟨h2eq.symm, h3g⟩⟩))
          · omega
        exact Or.inr ⟨h3eq, hIdx⟩

private theorem bidLe_refl (a : Bid) (ia : Fin 3) : bidLe a ia a ia := by
  unfold bidLe
  exact Or.inr ⟨rfl, Or.inr ⟨rfl, Or.inr ⟨rfl, Nat.le_refl _⟩⟩⟩

private theorem bidLt_of_lt_of_not_lt {a b c : Bid}
    (h1 : bidLt a b = true) (h2 : bidLt c b = false) : bidLt a c = true := by
  have hNot : ¬(bidLt c b = true) := by simp [h2]
  rw [bidLt_iff] at h1 hNot ⊢
  unfold i64ToInt at h1 hNot ⊢
  by_cases hc1 : c.remainingS.val < b.remainingS.val
  · exact False.elim (hNot (Or.inl hc1))
  · by_cases hbc1 : b.remainingS.val < c.remainingS.val
    · rcases h1 with h1a | ⟨h1a, _⟩
      · exact Or.inl (by omega)
      · exact Or.inl (by omega)
    · have heq1 : c.remainingS.val = b.remainingS.val := by omega
      by_cases hc2 : c.subsecNs.val < b.subsecNs.val
      · exact False.elim (hNot (Or.inr ⟨heq1, Or.inl hc2⟩))
      · by_cases hbc2 : b.subsecNs.val < c.subsecNs.val
        · rcases h1 with h1a | ⟨h1a, h1b | ⟨h1b, _⟩⟩
          · exact Or.inl (by omega)
          · exact Or.inr ⟨by omega, Or.inl (by omega)⟩
          · exact Or.inr ⟨by omega, Or.inl (by omega)⟩
        · have heq2 : c.subsecNs.val = b.subsecNs.val := by omega
          by_cases hc3 : (c.dueAt.val : Int) - (i64Bias : Int) < (b.dueAt.val : Int) - (i64Bias : Int)
          · exact False.elim (hNot (Or.inr ⟨heq1, Or.inr ⟨heq2, hc3⟩⟩))
          · rcases h1 with h1a | ⟨h1a, h1b | ⟨h1b, h1c⟩⟩
            · exact Or.inl (by omega)
            · exact Or.inr ⟨by omega, Or.inl (by omega)⟩
            · exact Or.inr ⟨by omega, Or.inr ⟨by omega, by omega⟩⟩

private theorem pick3_spec (p0 p1 p2 : Option Bid) :
    (pickStep (pickStep (pickStep none ⟨0, by decide⟩ p0) ⟨1, by decide⟩ p1) ⟨2, by decide⟩ p2 = none →
      p0 = none ∧ p1 = none ∧ p2 = none) ∧
    (∀ w bw,
      pickStep (pickStep (pickStep none ⟨0, by decide⟩ p0) ⟨1, by decide⟩ p1) ⟨2, by decide⟩ p2 = some (w, bw) →
      ∃ wf : Fin 3,
        w.val = wf.val ∧
        (match wf.val with | 0 => p0 | 1 => p1 | _ => p2) = some bw ∧
        (∀ bj, p0 = some bj → bidLe bw wf bj ⟨0, by decide⟩) ∧
        (∀ bj, p1 = some bj → bidLe bw wf bj ⟨1, by decide⟩) ∧
        (∀ bj, p2 = some bj → bidLe bw wf bj ⟨2, by decide⟩)) := by
  cases p0 with
  | none =>
    cases p1 with
    | none =>
      cases p2 with
      | none =>
        refine ⟨fun _ => ⟨rfl, rfl, rfl⟩, fun w bw h => by simp [pickStep] at h⟩
      | some v2 =>
        refine ⟨fun h => by simp [pickStep] at h, fun w bw h => ?_⟩
        simp only [pickStep] at h
        injection h with hEq
        have hw : w = ⟨2, by decide⟩ := congrArg Prod.fst hEq.symm
        have hbw : bw = v2 := congrArg Prod.snd hEq.symm
        subst hw; subst hbw
        refine ⟨⟨2, by decide⟩, rfl, rfl, (fun _ hj => nomatch hj), (fun _ hj => nomatch hj), ?_⟩
        intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_refl bw ⟨2, by decide⟩
    | some v1 =>
      cases p2 with
      | none =>
        refine ⟨fun h => by simp [pickStep] at h, fun w bw h => ?_⟩
        simp only [pickStep] at h
        injection h with hEq
        have hw : w = ⟨1, by decide⟩ := congrArg Prod.fst hEq.symm
        have hbw : bw = v1 := congrArg Prod.snd hEq.symm
        subst hw; subst hbw
        refine ⟨⟨1, by decide⟩, rfl, rfl, (fun _ hj => nomatch hj), ?_, (fun _ hj => nomatch hj)⟩
        intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_refl bw ⟨1, by decide⟩
      | some v2 =>
        refine ⟨fun h => ?_, fun w bw h => ?_⟩
        · simp only [pickStep] at h
          cases h21 : bidLt v2 v1 <;> simp [h21] at h
        · simp only [pickStep] at h
          cases h21 : bidLt v2 v1 with
          | true =>
            simp only [h21, ↓reduceIte] at h
            injection h with hEq
            have hw : w = ⟨2, by decide⟩ := congrArg Prod.fst hEq.symm
            have hbw : bw = v2 := congrArg Prod.snd hEq.symm
            subst hw; subst hbw
            refine ⟨⟨2, by decide⟩, rfl, rfl, (fun _ hj => nomatch hj), ?_, ?_⟩
            · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_of_lt h21
            · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_refl bw ⟨2, by decide⟩
          | false =>
            simp only [h21, Bool.false_eq_true, ↓reduceIte] at h
            injection h with hEq
            have hw : w = ⟨1, by decide⟩ := congrArg Prod.fst hEq.symm
            have hbw : bw = v1 := congrArg Prod.snd hEq.symm
            subst hw; subst hbw
            refine ⟨⟨1, by decide⟩, rfl, rfl, (fun _ hj => nomatch hj), ?_, ?_⟩
            · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_refl bw ⟨1, by decide⟩
            · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_of_not_lt h21 (by decide)
  | some v0 =>
    cases p1 with
    | none =>
      cases p2 with
      | none =>
        refine ⟨fun h => by simp [pickStep] at h, fun w bw h => ?_⟩
        simp only [pickStep] at h
        injection h with hEq
        have hw : w = ⟨0, by decide⟩ := congrArg Prod.fst hEq.symm
        have hbw : bw = v0 := congrArg Prod.snd hEq.symm
        subst hw; subst hbw
        refine ⟨⟨0, by decide⟩, rfl, rfl, ?_, (fun _ hj => nomatch hj), (fun _ hj => nomatch hj)⟩
        intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_refl bw ⟨0, by decide⟩
      | some v2 =>
        refine ⟨fun h => ?_, fun w bw h => ?_⟩
        · simp only [pickStep] at h
          cases h20 : bidLt v2 v0 <;> simp [h20] at h
        · simp only [pickStep] at h
          cases h20 : bidLt v2 v0 with
          | true =>
            simp only [h20, ↓reduceIte] at h
            injection h with hEq
            have hw : w = ⟨2, by decide⟩ := congrArg Prod.fst hEq.symm
            have hbw : bw = v2 := congrArg Prod.snd hEq.symm
            subst hw; subst hbw
            refine ⟨⟨2, by decide⟩, rfl, rfl, ?_, (fun _ hj => nomatch hj), ?_⟩
            · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_of_lt h20
            · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_refl bw ⟨2, by decide⟩
          | false =>
            simp only [h20, Bool.false_eq_true, ↓reduceIte] at h
            injection h with hEq
            have hw : w = ⟨0, by decide⟩ := congrArg Prod.fst hEq.symm
            have hbw : bw = v0 := congrArg Prod.snd hEq.symm
            subst hw; subst hbw
            refine ⟨⟨0, by decide⟩, rfl, rfl, ?_, (fun _ hj => nomatch hj), ?_⟩
            · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_refl bw ⟨0, by decide⟩
            · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_of_not_lt h20 (by decide)
    | some v1 =>
      cases p2 with
      | none =>
        refine ⟨fun h => ?_, fun w bw h => ?_⟩
        · simp only [pickStep] at h
          cases h10 : bidLt v1 v0 <;> simp [h10] at h
        · simp only [pickStep] at h
          cases h10 : bidLt v1 v0 with
          | true =>
            simp only [h10, ↓reduceIte] at h
            injection h with hEq
            have hw : w = ⟨1, by decide⟩ := congrArg Prod.fst hEq.symm
            have hbw : bw = v1 := congrArg Prod.snd hEq.symm
            subst hw; subst hbw
            refine ⟨⟨1, by decide⟩, rfl, rfl, ?_, ?_, (fun _ hj => nomatch hj)⟩
            · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_of_lt h10
            · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_refl bw ⟨1, by decide⟩
          | false =>
            simp only [h10, Bool.false_eq_true, ↓reduceIte] at h
            injection h with hEq
            have hw : w = ⟨0, by decide⟩ := congrArg Prod.fst hEq.symm
            have hbw : bw = v0 := congrArg Prod.snd hEq.symm
            subst hw; subst hbw
            refine ⟨⟨0, by decide⟩, rfl, rfl, ?_, ?_, (fun _ hj => nomatch hj)⟩
            · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_refl bw ⟨0, by decide⟩
            · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_of_not_lt h10 (by decide)
      | some v2 =>
        refine ⟨fun h => ?_, fun w bw h => ?_⟩
        · simp only [pickStep] at h
          cases h10 : bidLt v1 v0 <;> simp only [h10, Bool.false_eq_true, ↓reduceIte] at h
          · cases h20 : bidLt v2 v0 <;> simp [h20] at h
          · cases h21 : bidLt v2 v1 <;> simp [h21] at h
        · simp only [pickStep] at h
          cases h10 : bidLt v1 v0 with
          | true =>
            simp only [h10, ↓reduceIte] at h
            cases h21 : bidLt v2 v1 with
            | true =>
              simp only [h21, ↓reduceIte] at h
              injection h with hEq
              have hw : w = ⟨2, by decide⟩ := congrArg Prod.fst hEq.symm
              have hbw : bw = v2 := congrArg Prod.snd hEq.symm
              subst hw; subst hbw
              refine ⟨⟨2, by decide⟩, rfl, rfl, ?_, ?_, ?_⟩
              · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_of_lt (bidLt_trans h21 h10)
              · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_of_lt h21
              · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_refl bw ⟨2, by decide⟩
            | false =>
              simp only [h21, Bool.false_eq_true, ↓reduceIte] at h
              injection h with hEq
              have hw : w = ⟨1, by decide⟩ := congrArg Prod.fst hEq.symm
              have hbw : bw = v1 := congrArg Prod.snd hEq.symm
              subst hw; subst hbw
              refine ⟨⟨1, by decide⟩, rfl, rfl, ?_, ?_, ?_⟩
              · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_of_lt h10
              · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_refl bw ⟨1, by decide⟩
              · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_of_not_lt h21 (by decide)
          | false =>
            simp only [h10, Bool.false_eq_true, ↓reduceIte] at h
            cases h20 : bidLt v2 v0 with
            | true =>
              simp only [h20, ↓reduceIte] at h
              injection h with hEq
              have hw : w = ⟨2, by decide⟩ := congrArg Prod.fst hEq.symm
              have hbw : bw = v2 := congrArg Prod.snd hEq.symm
              subst hw; subst hbw
              refine ⟨⟨2, by decide⟩, rfl, rfl, ?_, ?_, ?_⟩
              · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_of_lt h20
              · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_of_lt (bidLt_of_lt_of_not_lt h20 h10)
              · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_refl bw ⟨2, by decide⟩
            | false =>
              simp only [h20, Bool.false_eq_true, ↓reduceIte] at h
              injection h with hEq
              have hw : w = ⟨0, by decide⟩ := congrArg Prod.fst hEq.symm
              have hbw : bw = v0 := congrArg Prod.snd hEq.symm
              subst hw; subst hbw
              refine ⟨⟨0, by decide⟩, rfl, rfl, ?_, ?_, ?_⟩
              · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_refl bw ⟨0, by decide⟩
              · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_of_not_lt h10 (by decide)
              · intro bj hj; injection hj with hBeq; subst hBeq; exact bidLe_of_not_lt h20 (by decide)

private theorem pool_all_none_implies_bids_none (bids : Bids)
    (h0 : poolBid bids.b0 (hasUnserved bids) = none)
    (h1 : poolBid bids.b1 (hasUnserved bids) = none)
    (h2 : poolBid bids.b2 (hasUnserved bids) = none) :
    bids.b0 = none ∧ bids.b1 = none ∧ bids.b2 = none := by
  rcases bids with ⟨b0, b1, b2⟩
  cases b0 with
  | none =>
    cases b1 with
    | none =>
      cases b2 with
      | none => exact ⟨rfl, rfl, rfl⟩
      | some v2 => cases hS2 : v2.served <;> simp [poolBid, hasUnserved, hS2] at h2
    | some v1 =>
      cases b2 with
      | none => cases hS1 : v1.served <;> simp [poolBid, hasUnserved, hS1] at h1
      | some v2 => cases hS1 : v1.served <;> cases hS2 : v2.served <;> simp [poolBid, hasUnserved, hS1, hS2] at h1 h2
  | some v0 =>
    cases b1 with
    | none =>
      cases b2 with
      | none => cases hS0 : v0.served <;> simp [poolBid, hasUnserved, hS0] at h0
      | some v2 => cases hS0 : v0.served <;> cases hS2 : v2.served <;> simp [poolBid, hasUnserved, hS0, hS2] at h0 h2
    | some v1 =>
      cases b2 with
      | none => cases hS0 : v0.served <;> cases hS1 : v1.served <;> simp [poolBid, hasUnserved, hS0, hS1] at h0 h1
      | some v2 =>
        cases hS0 : v0.served <;> cases hS1 : v1.served <;> cases hS2 : v2.served <;>
          simp [poolBid, hasUnserved, hS0, hS1, hS2] at h0 h1 h2

private theorem eligibleMask_zero_iff (bids : Bids) :
    (eligibleMask bids).val = 0 ↔ bids.b0 = none ∧ bids.b1 = none ∧ bids.b2 = none := by
  rcases bids with ⟨b0, b1, b2⟩
  cases b0 <;> cases b1 <;> cases b2 <;> simp [eligibleMask]

private theorem choose_spec (bids : Bids) :
    (choose bids = none → bids.b0 = none ∧ bids.b1 = none ∧ bids.b2 = none) ∧
    (∀ c, choose bids = some c →
      ∃ (w : Fin 3) (bw : Bid),
        c.winner.val = w.val ∧
        poolBid (slotBid bids w) (hasUnserved bids) = some bw ∧
        c.resetMask = (if hasUnserved bids then ⟨0, by decide⟩ else eligibleMask bids) ∧
        ∀ (j : Fin 3) (bj : Bid),
          poolBid (slotBid bids j) (hasUnserved bids) = some bj →
          bidLe bw w bj j) := by
  constructor
  · intro hNone
    unfold choose at hNone
    dsimp only at hNone
    by_cases hE : (eligibleMask bids).val == 0
    · exact (eligibleMask_zero_iff bids).1 (eq_of_beq hE)
    · simp only [hE, Bool.false_eq_true, ↓reduceIte] at hNone
      cases hPick : pickStep (pickStep (pickStep none ⟨0, by decide⟩ (poolBid bids.b0 (hasUnserved bids)))
          ⟨1, by decide⟩ (poolBid bids.b1 (hasUnserved bids))) ⟨2, by decide⟩ (poolBid bids.b2 (hasUnserved bids)) with
      | some _ => rw [hPick] at hNone; cases hNone
      | none =>
        have ⟨p0, p1, p2⟩ := (pick3_spec _ _ _).1 hPick
        exact pool_all_none_implies_bids_none bids p0 p1 p2
  · intro c hSome
    unfold choose at hSome
    dsimp only at hSome
    by_cases hE : (eligibleMask bids).val == 0
    · simp [hE] at hSome
    · simp only [hE, Bool.false_eq_true, ↓reduceIte] at hSome
      cases hPick : pickStep (pickStep (pickStep none ⟨0, by decide⟩ (poolBid bids.b0 (hasUnserved bids)))
          ⟨1, by decide⟩ (poolBid bids.b1 (hasUnserved bids))) ⟨2, by decide⟩ (poolBid bids.b2 (hasUnserved bids)) with
      | none => rw [hPick] at hSome; cases hSome
      | some p =>
        rcases p with ⟨w, bw⟩
        rw [hPick] at hSome
        injection hSome with hEq
        subst hEq
        obtain ⟨wf, hwf, hSlot, hMin0, hMin1, hMin2⟩ := (pick3_spec _ _ _).2 w bw hPick
        refine ⟨wf, bw, hwf, ?_, rfl, ?_⟩
        · rcases wf with ⟨v, hv⟩
          match v, hv with
          | 0, _ => exact hSlot
          | 1, _ => exact hSlot
          | 2, _ => exact hSlot
        · intro j bj hj
          rcases j with ⟨vj, hvj⟩
          match vj, hvj with
          | 0, _ => exact hMin0 bj hj
          | 1, _ => exact hMin1 bj hj
          | 2, _ => exact hMin2 bj hj

theorem empty_iff_no_choice (bids : Bids) :
    choose bids = none ↔ ∀ i : Fin 3, slotBid bids i = none := by
  constructor
  · intro hNone
    have ⟨h0, h1, h2⟩ := (choose_spec bids).1 hNone
    exact fin3_elim h0 h1 h2
  · intro hAll
    have h0 : bids.b0 = none := by simpa [slotBid] using hAll ⟨0, by decide⟩
    have h1 : bids.b1 = none := by simpa [slotBid] using hAll ⟨1, by decide⟩
    have h2 : bids.b2 = none := by simpa [slotBid] using hAll ⟨2, by decide⟩
    rcases bids with ⟨b0, b1, b2⟩
    simp only at h0 h1 h2
    subst h0; subst h1; subst h2
    rfl

theorem winner_is_eligible (bids : Bids) (c : Choice) (h : choose bids = some c) :
    ∃ (w : Fin 3) (b : Bid), c.winner.val = w.val ∧ slotBid bids w = some b := by
  obtain ⟨w, bw, hw, hPool, _, _⟩ := (choose_spec bids).2 c h
  cases hSlot : slotBid bids w with
  | none =>
    simp [poolBid, hSlot] at hPool
  | some b =>
    exact ⟨w, b, hw, hSlot⟩

private theorem hasUnserved_iff (bids : Bids) :
    hasUnserved bids = true ↔ ∃ (j : Fin 3) (bj : Bid), slotBid bids j = some bj ∧ bj.served = false := by
  rcases bids with ⟨b0, b1, b2⟩
  constructor
  · intro hU
    unfold hasUnserved at hU
    cases b0 with
    | some v0 =>
      cases hS0 : v0.served
      · exact ⟨⟨0, by decide⟩, v0, rfl, hS0⟩
      · simp only [hS0, Bool.not_true, Bool.false_or] at hU
        cases b1 with
        | some v1 =>
          cases hS1 : v1.served
          · exact ⟨⟨1, by decide⟩, v1, rfl, hS1⟩
          · simp only [hS1, Bool.not_true, Bool.false_or] at hU
            cases b2 with
            | some v2 =>
              cases hS2 : v2.served
              · exact ⟨⟨2, by decide⟩, v2, rfl, hS2⟩
              · simp [hS2] at hU
            | none => simp at hU
        | none =>
          simp only [Bool.false_or] at hU
          cases b2 with
          | some v2 =>
            cases hS2 : v2.served
            · exact ⟨⟨2, by decide⟩, v2, rfl, hS2⟩
            · simp [hS2] at hU
          | none => simp at hU
    | none =>
      simp only [Bool.false_or] at hU
      cases b1 with
      | some v1 =>
        cases hS1 : v1.served
        · exact ⟨⟨1, by decide⟩, v1, rfl, hS1⟩
        · simp only [hS1, Bool.not_true, Bool.false_or] at hU
          cases b2 with
          | some v2 =>
            cases hS2 : v2.served
            · exact ⟨⟨2, by decide⟩, v2, rfl, hS2⟩
            · simp [hS2] at hU
          | none => simp at hU
      | none =>
        simp only [Bool.false_or] at hU
        cases b2 with
        | some v2 =>
          cases hS2 : v2.served
          · exact ⟨⟨2, by decide⟩, v2, rfl, hS2⟩
          · simp [hS2] at hU
        | none => simp at hU
  · intro ⟨j, bj, hj, hS⟩
    rcases j with ⟨vj, hvj⟩
    match vj, hvj with
    | 0, _ =>
      simp only [slotBid] at hj
      subst hj
      simp [hasUnserved, hS]
    | 1, _ =>
      simp only [slotBid] at hj
      subst hj
      simp [hasUnserved, hS]
    | 2, _ =>
      simp only [slotBid] at hj
      subst hj
      simp [hasUnserved, hS]

theorem unserved_precedes_served
    (bids : Bids) (c : Choice) (h : choose bids = some c)
    (hEx : ∃ (j : Fin 3) (bj : Bid), slotBid bids j = some bj ∧ bj.served = false) :
    ∀ (w : Fin 3) (bw : Bid), c.winner.val = w.val → slotBid bids w = some bw → bw.served = false := by
  have hU : hasUnserved bids = true := (hasUnserved_iff bids).2 hEx
  obtain ⟨w0, bw0, hw0, hPool, _, _⟩ := (choose_spec bids).2 c h
  intro w bw hw hSlot
  have hEqW : w = w0 := Fin.ext (hw.symm.trans hw0)
  subst hEqW
  rw [hSlot, hU] at hPool
  unfold poolBid at hPool
  cases hServ : bw.served with
  | false => rfl
  | true => simp [hServ] at hPool

theorem minimum_freshness_due_lane
    (bids : Bids) (c : Choice) (h : choose bids = some c) :
    ∀ (w : Fin 3) (bw : Bid),
      c.winner.val = w.val →
      slotBid bids w = some bw →
      ∀ (j : Fin 3) (bj : Bid),
        slotBid bids j = some bj →
        (bj.served = false ∨ c.resetMask.val ≠ 0) →
        bidLe bw w bj j := by
  obtain ⟨w0, bw0, hw0, hPool0, hReset, hMin⟩ := (choose_spec bids).2 c h
  intro w bw hw hSlot j bj hj hInPool
  have hEqW : w = w0 := Fin.ext (hw.symm.trans hw0)
  subst hEqW
  rw [hSlot] at hPool0
  simp only [poolBid] at hPool0
  have hBwEq : bw0 = bw := by
    by_cases hSkip : (hasUnserved bids && bw.served) = true
    · simp [hSkip] at hPool0
    · simp only [hSkip] at hPool0
      injection hPool0 with hEq
      exact hEq.symm
  subst hBwEq
  apply hMin j bj
  rw [hj]
  unfold poolBid
  rcases hInPool with hUn | hResNz
  · simp [hUn]
  · cases hU : hasUnserved bids with
    | false => simp
    | true =>
      rw [hU] at hReset
      simp only [↓reduceIte] at hReset
      rw [hReset] at hResNz
      exact False.elim (hResNz rfl)

private theorem eligibleMask_pos_of_some (bids : Bids) (i : Fin 3) (b : Bid)
    (h : slotBid bids i = some b) : (eligibleMask bids).val ≠ 0 := by
  intro hZero
  have ⟨h0, h1, h2⟩ := (eligibleMask_zero_iff bids).1 hZero
  rcases i with ⟨vi, hvi⟩
  match vi, hvi with
  | 0, _ => simp only [slotBid] at h; rw [h0] at h; cases h
  | 1, _ => simp only [slotBid] at h; rw [h1] at h; cases h
  | 2, _ => simp only [slotBid] at h; rw [h2] at h; cases h

theorem reset_exactly_eligible (bids : Bids) (c : Choice) (h : choose bids = some c) :
    (c.resetMask.val ≠ 0 ↔ ∀ (i : Fin 3) (b : Bid), slotBid bids i = some b → b.served = true) ∧
    (c.resetMask.val ≠ 0 → c.resetMask = eligibleMask bids) ∧
    (c.resetMask.val = 0 ∨ c.resetMask = eligibleMask bids) := by
  obtain ⟨w, bw, _, hPool, hReset, _⟩ := (choose_spec bids).2 c h
  have hSlotW : ∃ b, slotBid bids w = some b := by
    cases hS : slotBid bids w with
    | none => simp [poolBid, hS] at hPool
    | some b => exact ⟨b, rfl⟩
  obtain ⟨b, hb⟩ := hSlotW
  have hEPos : (eligibleMask bids).val ≠ 0 := eligibleMask_pos_of_some bids w b hb
  cases hU : hasUnserved bids with
  | true =>
    rw [hU] at hReset
    simp only [↓reduceIte] at hReset
    have hEx := (hasUnserved_iff bids).1 hU
    refine ⟨?_, ?_, Or.inl (by rw [hReset])⟩
    · constructor
      · intro hNz
        rw [hReset] at hNz
        exact False.elim (hNz rfl)
      · intro hAll
        obtain ⟨j, bj, hj, hF⟩ := hEx
        have hT := hAll j bj hj
        rw [hT] at hF
        cases hF
    · intro hNz
      rw [hReset] at hNz
      exact False.elim (hNz rfl)
  | false =>
    rw [hU] at hReset
    simp only [Bool.false_eq_true, ↓reduceIte] at hReset
    refine ⟨?_, fun _ => hReset, Or.inr hReset⟩
    constructor
    · intro _ i bi hi
      cases hS : bi.served with
      | true => rfl
      | false =>
        have hUT : hasUnserved bids = true := (hasUnserved_iff bids).2 ⟨i, bi, hi, hS⟩
        rw [hU] at hUT
        cases hUT
    · intro _
      rw [hReset]
      exact hEPos

private theorem testBit_eligibleMask (bids : Bids) (i : Fin 3) :
    Nat.testBit (eligibleMask bids).val i.val = (slotBid bids i).isSome := by
  rcases bids with ⟨b0, b1, b2⟩
  rcases i with ⟨vi, hvi⟩
  match vi, hvi with
  | 0, _ => cases b0 <;> cases b1 <;> cases b2 <;> (simp [eligibleMask, slotBid]; try decide)
  | 1, _ => cases b0 <;> cases b1 <;> cases b2 <;> (simp [eligibleMask, slotBid]; try decide)
  | 2, _ => cases b0 <;> cases b1 <;> cases b2 <;> (simp [eligibleMask, slotBid]; try decide)

theorem excluded_bits_preserved
    (m : Fin 3 → Bool) (bids : Bids) (c : Choice)
    (_hCons : Consistent m bids) (h : choose bids = some c) :
    ∀ i : Fin 3, slotBid bids i = none → applyMask m c i = m i := by
  intro i hi
  obtain ⟨w, bw, hw, hSlotW⟩ := winner_is_eligible bids c h
  have hNe : i.val ≠ c.winner.val := by
    intro hEq
    have hIEqW : i = w := Fin.ext (hEq.trans hw)
    rw [← hIEqW, hi] at hSlotW
    cases hSlotW
  unfold applyMask
  have hBeqF : (i.val == c.winner.val) = false := beq_false_of_ne hNe
  simp only [hBeqF, Bool.false_eq_true, ↓reduceIte]
  have hOr := (reset_exactly_eligible bids c h).2.2
  rcases hOr with hZero | hEqE
  · rw [hZero]
    simp
  · rw [hEqE, testBit_eligibleMask, hi]
    simp

theorem winner_marked_served
    (m : Fin 3 → Bool) (bids : Bids) (c : Choice) (_h : choose bids = some c) :
    ∀ w : Fin 3, c.winner.val = w.val → applyMask m c w = true := by
  intro w hw
  unfold applyMask
  have hBeq : (w.val == c.winner.val) = true := beq_iff_eq.mpr hw.symm
  simp [hBeq]

theorem failed_admission_stutters
    (m m' : Fin 3 → Bool) (bids : Bids) (oc : Option Choice)
    (h : Step m bids false oc m') :
    m' = m := by
  cases h
  rfl

private theorem rank_le_four (m : Fin 3 → Bool) (t : Fin 3) : rank m t ≤ 4 := by
  unfold rank otherUnserved
  rcases t with ⟨vt, hvt⟩
  match vt, hvt with
  | 0, _ => cases m ⟨0, by decide⟩ <;> cases m ⟨1, by decide⟩ <;> cases m ⟨2, by decide⟩ <;> simp
  | 1, _ => cases m ⟨0, by decide⟩ <;> cases m ⟨1, by decide⟩ <;> cases m ⟨2, by decide⟩ <;> simp
  | 2, _ => cases m ⟨0, by decide⟩ <;> cases m ⟨1, by decide⟩ <;> cases m ⟨2, by decide⟩ <;> simp

private theorem rank_le_two_of_unserved (m : Fin 3 → Bool) (t : Fin 3) (h : m t = false) :
    rank m t ≤ 2 := by
  unfold rank otherUnserved
  rcases t with ⟨vt, hvt⟩
  match vt, hvt with
  | 0, _ =>
    cases h0 : m ⟨0, by decide⟩ <;> cases h1 : m ⟨1, by decide⟩ <;> cases h2 : m ⟨2, by decide⟩ <;> simp_all
  | 1, _ =>
    cases h0 : m ⟨0, by decide⟩ <;> cases h1 : m ⟨1, by decide⟩ <;> cases h2 : m ⟨2, by decide⟩ <;> simp_all
  | 2, _ =>
    cases h0 : m ⟨0, by decide⟩ <;> cases h1 : m ⟨1, by decide⟩ <;> cases h2 : m ⟨2, by decide⟩ <;> simp_all

private theorem rank_decrease_ordinary
    (m : Fin 3 → Bool) (t w : Fin 3)
    (hNe : w ≠ t) (hUn : m w = false) :
    rank (fun i => if i.val == w.val then true else m i) t < rank m t := by
  unfold rank otherUnserved
  rcases t with ⟨vt, hvt⟩
  rcases w with ⟨vw, hvw⟩
  match vt, hvt, vw, hvw with
  | 0, _, 0, _ => exact False.elim (hNe rfl)
  | 1, _, 1, _ => exact False.elim (hNe rfl)
  | 2, _, 2, _ => exact False.elim (hNe rfl)
  | 0, _, 1, _ =>
    cases h0 : m ⟨0, by decide⟩ <;> cases h1 : m ⟨1, by decide⟩ <;> cases h2 : m ⟨2, by decide⟩ <;> simp_all
  | 0, _, 2, _ =>
    cases h0 : m ⟨0, by decide⟩ <;> cases h1 : m ⟨1, by decide⟩ <;> cases h2 : m ⟨2, by decide⟩ <;> simp_all
  | 1, _, 0, _ =>
    cases h0 : m ⟨0, by decide⟩ <;> cases h1 : m ⟨1, by decide⟩ <;> cases h2 : m ⟨2, by decide⟩ <;> simp_all
  | 1, _, 2, _ =>
    cases h0 : m ⟨0, by decide⟩ <;> cases h1 : m ⟨1, by decide⟩ <;> cases h2 : m ⟨2, by decide⟩ <;> simp_all
  | 2, _, 0, _ =>
    cases h0 : m ⟨0, by decide⟩ <;> cases h1 : m ⟨1, by decide⟩ <;> cases h2 : m ⟨2, by decide⟩ <;> simp_all
  | 2, _, 1, _ =>
    cases h0 : m ⟨0, by decide⟩ <;> cases h1 : m ⟨1, by decide⟩ <;> cases h2 : m ⟨2, by decide⟩ <;> simp_all

private theorem rank_decrease_reset
    (m m' : Fin 3 → Bool) (t w : Fin 3)
    (hNe : w ≠ t) (hMT : m t = true) (hM'T : m' t = false) (hM'W : m' w = true) :
    rank m' t < rank m t := by
  unfold rank otherUnserved
  rcases t with ⟨vt, hvt⟩
  rcases w with ⟨vw, hvw⟩
  match vt, hvt, vw, hvw with
  | 0, _, 0, _ => exact False.elim (hNe rfl)
  | 1, _, 1, _ => exact False.elim (hNe rfl)
  | 2, _, 2, _ => exact False.elim (hNe rfl)
  | 0, _, 1, _ =>
    cases h0 : m ⟨0, by decide⟩ <;> cases h1 : m ⟨1, by decide⟩ <;> cases h2 : m ⟨2, by decide⟩ <;>
    cases h0' : m' ⟨0, by decide⟩ <;> cases h1' : m' ⟨1, by decide⟩ <;> cases h2' : m' ⟨2, by decide⟩ <;> simp_all
  | 0, _, 2, _ =>
    cases h0 : m ⟨0, by decide⟩ <;> cases h1 : m ⟨1, by decide⟩ <;> cases h2 : m ⟨2, by decide⟩ <;>
    cases h0' : m' ⟨0, by decide⟩ <;> cases h1' : m' ⟨1, by decide⟩ <;> cases h2' : m' ⟨2, by decide⟩ <;> simp_all
  | 1, _, 0, _ =>
    cases h0 : m ⟨0, by decide⟩ <;> cases h1 : m ⟨1, by decide⟩ <;> cases h2 : m ⟨2, by decide⟩ <;>
    cases h0' : m' ⟨0, by decide⟩ <;> cases h1' : m' ⟨1, by decide⟩ <;> cases h2' : m' ⟨2, by decide⟩ <;> simp_all
  | 1, _, 2, _ =>
    cases h0 : m ⟨0, by decide⟩ <;> cases h1 : m ⟨1, by decide⟩ <;> cases h2 : m ⟨2, by decide⟩ <;>
    cases h0' : m' ⟨0, by decide⟩ <;> cases h1' : m' ⟨1, by decide⟩ <;> cases h2' : m' ⟨2, by decide⟩ <;> simp_all
  | 2, _, 0, _ =>
    cases h0 : m ⟨0, by decide⟩ <;> cases h1 : m ⟨1, by decide⟩ <;> cases h2 : m ⟨2, by decide⟩ <;>
    cases h0' : m' ⟨0, by decide⟩ <;> cases h1' : m' ⟨1, by decide⟩ <;> cases h2' : m' ⟨2, by decide⟩ <;> simp_all
  | 2, _, 1, _ =>
    cases h0 : m ⟨0, by decide⟩ <;> cases h1 : m ⟨1, by decide⟩ <;> cases h2 : m ⟨2, by decide⟩ <;>
    cases h0' : m' ⟨0, by decide⟩ <;> cases h1' : m' ⟨1, by decide⟩ <;> cases h2' : m' ⟨2, by decide⟩ <;> simp_all

theorem miss_rank_decreases
    (m : Fin 3 → Bool) (bids : Bids) (c : Choice) (t : Fin 3)
    (hCons : Consistent m bids)
    (hElig : ∃ bt, slotBid bids t = some bt)
    (hChoose : choose bids = some c)
    (hMiss : c.winner.val ≠ t.val) :
    rank (applyMask m c) t < rank m t := by
  obtain ⟨bt, hbt⟩ := hElig
  obtain ⟨w, bw, hw, hbw⟩ := winner_is_eligible bids c hChoose
  have hWNeT : w ≠ t := by
    intro hEq
    subst hEq
    exact hMiss hw
  have hResCases := reset_exactly_eligible bids c hChoose
  rcases hResCases.2.2 with hResZero | hResEqE
  · have hExUn : ∃ (j : Fin 3) (bj : Bid), slotBid bids j = some bj ∧ bj.served = false := by
      cases hU : hasUnserved bids with
      | true => exact (hasUnserved_iff bids).1 hU
      | false =>
        have hAll : ∀ (i : Fin 3) (b : Bid), slotBid bids i = some b → b.served = true := by
          intro i bi hi
          cases hS : bi.served with
          | true => rfl
          | false =>
            have hUT := (hasUnserved_iff bids).2 ⟨i, bi, hi, hS⟩
            rw [hU] at hUT
            cases hUT
        have hNz := hResCases.1.2 hAll
        exact False.elim (hNz hResZero)
    have hBwUn : bw.served = false := unserved_precedes_served bids c hChoose hExUn w bw hw hbw
    have hMW : m w = false := by
      have := hCons w bw hbw
      rw [hBwUn] at this
      exact this.symm
    have hAppEq : applyMask m c = (fun i => if i.val == w.val then true else m i) := by
      funext i
      unfold applyMask
      rw [hw, hResZero]
      simp
    rw [hAppEq]
    exact rank_decrease_ordinary m t w hWNeT hMW
  · have hEPos : (eligibleMask bids).val ≠ 0 := eligibleMask_pos_of_some bids t bt hbt
    have hResNz : c.resetMask.val ≠ 0 := by rw [hResEqE]; exact hEPos
    have hAllServed := hResCases.1.1 hResNz
    have hBtServed : bt.served = true := hAllServed t bt hbt
    have hMT : m t = true := (hCons t bt hbt).symm.trans hBtServed
    have hM'T : applyMask m c t = false := by
      unfold applyMask
      have hBeqF : (t.val == c.winner.val) = false := beq_false_of_ne (Ne.symm hMiss)
      simp only [hBeqF, Bool.false_eq_true, ↓reduceIte]
      rw [hResEqE, testBit_eligibleMask, hbt]
      simp
    have hM'W : applyMask m c w = true := winner_marked_served m bids c hChoose w hw
    exact rank_decrease_reset m (applyMask m c) t w hWNeT hMT hM'T hM'W

private theorem committed_step_inv
    (m m' : Fin 3 → Bool) (bids : Bids) (oc : Option Choice)
    (h : Step m bids true oc m') :
    ∃ c, oc = some c ∧ Consistent m bids ∧ choose bids = some c ∧ m' = applyMask m c := by
  cases h with
  | committed c hCons hCh =>
    exact ⟨c, rfl, hCons, hCh, rfl⟩

theorem unserved_within_three
    (m0 : Fin 3 → Bool) (t : Fin 3)
    (b0 b1 b2 : Bids) (c0 c1 c2 : Choice)
    (hInit : m0 t = false)
    (hE0 : ∃ bt, slotBid b0 t = some bt)
    (hE1 : ∃ bt, slotBid b1 t = some bt)
    (hE2 : ∃ bt, slotBid b2 t = some bt)
    (hS0 : Step m0 b0 true (some c0) (applyMask m0 c0))
    (hS1 : Step (applyMask m0 c0) b1 true (some c1) (applyMask (applyMask m0 c0) c1))
    (hS2 : Step (applyMask (applyMask m0 c0) c1) b2 true (some c2) (applyMask (applyMask (applyMask m0 c0) c1) c2)) :
    c0.winner.val = t.val ∨ c1.winner.val = t.val ∨ c2.winner.val = t.val := by
  obtain ⟨c0', hEq0, hC0, hCh0, _⟩ := committed_step_inv _ _ _ _ hS0
  injection hEq0 with hEq0'; subst hEq0'
  obtain ⟨c1', hEq1, hC1, hCh1, _⟩ := committed_step_inv _ _ _ _ hS1
  injection hEq1 with hEq1'; subst hEq1'
  obtain ⟨c2', hEq2, hC2, hCh2, _⟩ := committed_step_inv _ _ _ _ hS2
  injection hEq2 with hEq2'; subst hEq2'
  by_cases h0 : c0.winner.val = t.val
  · exact Or.inl h0
  · by_cases h1 : c1.winner.val = t.val
    · exact Or.inr (Or.inl h1)
    · by_cases h2 : c2.winner.val = t.val
      · exact Or.inr (Or.inr h2)
      · have hr0 : rank m0 t ≤ 2 := rank_le_two_of_unserved m0 t hInit
        have hr1 := miss_rank_decreases m0 b0 c0 t hC0 hE0 hCh0 h0
        have hr2 := miss_rank_decreases (applyMask m0 c0) b1 c1 t hC1 hE1 hCh1 h1
        have hr3 := miss_rank_decreases (applyMask (applyMask m0 c0) c1) b2 c2 t hC2 hE2 hCh2 h2
        omega

theorem continuous_within_five
    (m0 : Fin 3 → Bool) (t : Fin 3)
    (b0 b1 b2 b3 b4 : Bids) (c0 c1 c2 c3 c4 : Choice)
    (hE0 : ∃ bt, slotBid b0 t = some bt)
    (hE1 : ∃ bt, slotBid b1 t = some bt)
    (hE2 : ∃ bt, slotBid b2 t = some bt)
    (hE3 : ∃ bt, slotBid b3 t = some bt)
    (hE4 : ∃ bt, slotBid b4 t = some bt)
    (hS0 : Step m0 b0 true (some c0) (applyMask m0 c0))
    (hS1 : Step (applyMask m0 c0) b1 true (some c1) (applyMask (applyMask m0 c0) c1))
    (hS2 : Step (applyMask (applyMask m0 c0) c1) b2 true (some c2) (applyMask (applyMask (applyMask m0 c0) c1) c2))
    (hS3 : Step (applyMask (applyMask (applyMask m0 c0) c1) c2) b3 true (some c3)
      (applyMask (applyMask (applyMask (applyMask m0 c0) c1) c2) c3))
    (hS4 : Step (applyMask (applyMask (applyMask (applyMask m0 c0) c1) c2) c3) b4 true (some c4)
      (applyMask (applyMask (applyMask (applyMask (applyMask m0 c0) c1) c2) c3) c4)) :
    c0.winner.val = t.val ∨ c1.winner.val = t.val ∨ c2.winner.val = t.val ∨
    c3.winner.val = t.val ∨ c4.winner.val = t.val := by
  obtain ⟨c0', hEq0, hC0, hCh0, _⟩ := committed_step_inv _ _ _ _ hS0
  injection hEq0 with hEq0'; subst hEq0'
  obtain ⟨c1', hEq1, hC1, hCh1, _⟩ := committed_step_inv _ _ _ _ hS1
  injection hEq1 with hEq1'; subst hEq1'
  obtain ⟨c2', hEq2, hC2, hCh2, _⟩ := committed_step_inv _ _ _ _ hS2
  injection hEq2 with hEq2'; subst hEq2'
  obtain ⟨c3', hEq3, hC3, hCh3, _⟩ := committed_step_inv _ _ _ _ hS3
  injection hEq3 with hEq3'; subst hEq3'
  obtain ⟨c4', hEq4, hC4, hCh4, _⟩ := committed_step_inv _ _ _ _ hS4
  injection hEq4 with hEq4'; subst hEq4'
  by_cases h0 : c0.winner.val = t.val
  · exact Or.inl h0
  · by_cases h1 : c1.winner.val = t.val
    · exact Or.inr (Or.inl h1)
    · by_cases h2 : c2.winner.val = t.val
      · exact Or.inr (Or.inr (Or.inl h2))
      · by_cases h3 : c3.winner.val = t.val
        · exact Or.inr (Or.inr (Or.inr (Or.inl h3)))
        · by_cases h4 : c4.winner.val = t.val
          · exact Or.inr (Or.inr (Or.inr (Or.inr h4)))
          · have hr0 : rank m0 t ≤ 4 := rank_le_four m0 t
            have hr1 := miss_rank_decreases m0 b0 c0 t hC0 hE0 hCh0 h0
            have hr2 := miss_rank_decreases _ b1 c1 t hC1 hE1 hCh1 h1
            have hr3 := miss_rank_decreases _ b2 c2 t hC2 hE2 hCh2 h2
            have hr4 := miss_rank_decreases _ b3 c3 t hC3 hE3 hCh3 h3
            have hr5 := miss_rank_decreases _ b4 c4 t hC4 hE4 hCh4 h4
            omega

private def mkBid (served : Bool) (rem : Nat) (hRem : rem < 2 ^ 64) : Bid :=
  {
    served := served
    remainingS := ⟨rem, hRem⟩
    subsecNs := ⟨0, by decide⟩
    dueAt := ⟨i64Bias, by decide⟩
  }

theorem five_bound_tight :
    ∃ (m0 : Fin 3 → Bool) (b0 b1 b2 b3 b4 : Bids) (c0 c1 c2 c3 c4 : Choice),
      (∃ bt, slotBid b0 ⟨0, by decide⟩ = some bt) ∧
      (∃ bt, slotBid b1 ⟨0, by decide⟩ = some bt) ∧
      (∃ bt, slotBid b2 ⟨0, by decide⟩ = some bt) ∧
      (∃ bt, slotBid b3 ⟨0, by decide⟩ = some bt) ∧
      (∃ bt, slotBid b4 ⟨0, by decide⟩ = some bt) ∧
      Step m0 b0 true (some c0) (applyMask m0 c0) ∧
      Step (applyMask m0 c0) b1 true (some c1) (applyMask (applyMask m0 c0) c1) ∧
      Step (applyMask (applyMask m0 c0) c1) b2 true (some c2) (applyMask (applyMask (applyMask m0 c0) c1) c2) ∧
      Step (applyMask (applyMask (applyMask m0 c0) c1) c2) b3 true (some c3)
        (applyMask (applyMask (applyMask (applyMask m0 c0) c1) c2) c3) ∧
      Step (applyMask (applyMask (applyMask (applyMask m0 c0) c1) c2) c3) b4 true (some c4)
        (applyMask (applyMask (applyMask (applyMask (applyMask m0 c0) c1) c2) c3) c4) ∧
      c0.winner.val = 1 ∧ c1.winner.val = 2 ∧ c2.winner.val = 2 ∧ c3.winner.val = 1 ∧ c4.winner.val = 0 := by
  let m0 : Fin 3 → Bool := fun i => i.val == 0
  let b0 : Bids := {
    b0 := some (mkBid true 10 (by decide))
    b1 := some (mkBid false 1 (by decide))
    b2 := some (mkBid false 2 (by decide))
  }
  let c0 : Choice := { winner := ⟨1, by decide⟩, resetMask := ⟨0, by decide⟩ }
  let b1 : Bids := {
    b0 := some (mkBid true 10 (by decide))
    b1 := some (mkBid true 10 (by decide))
    b2 := some (mkBid false 2 (by decide))
  }
  let c1 : Choice := { winner := ⟨2, by decide⟩, resetMask := ⟨0, by decide⟩ }
  let b2 : Bids := {
    b0 := some (mkBid true 10 (by decide))
    b1 := some (mkBid true 5 (by decide))
    b2 := some (mkBid true 1 (by decide))
  }
  let c2 : Choice := { winner := ⟨2, by decide⟩, resetMask := ⟨7, by decide⟩ }
  let b3 : Bids := {
    b0 := some (mkBid false 10 (by decide))
    b1 := some (mkBid false 1 (by decide))
    b2 := some (mkBid true 1 (by decide))
  }
  let c3 : Choice := { winner := ⟨1, by decide⟩, resetMask := ⟨0, by decide⟩ }
  let b4 : Bids := {
    b0 := some (mkBid false 10 (by decide))
    b1 := some (mkBid true 1 (by decide))
    b2 := some (mkBid true 1 (by decide))
  }
  let c4 : Choice := { winner := ⟨0, by decide⟩, resetMask := ⟨0, by decide⟩ }
  refine ⟨m0, b0, b1, b2, b3, b4, c0, c1, c2, c3, c4,
    ⟨_, rfl⟩, ⟨_, rfl⟩, ⟨_, rfl⟩, ⟨_, rfl⟩, ⟨_, rfl⟩,
    ?_, ?_, ?_, ?_, ?_, rfl, rfl, rfl, rfl, rfl⟩
  · refine Step.committed m0 b0 c0 ?_ (by decide)
    exact fin3_elim
      (fun b hb => by injection hb with hEq; subst hEq; rfl)
      (fun b hb => by injection hb with hEq; subst hEq; rfl)
      (fun b hb => by injection hb with hEq; subst hEq; rfl)
  · refine Step.committed _ b1 c1 ?_ (by decide)
    exact fin3_elim
      (fun b hb => by injection hb with hEq; subst hEq; decide)
      (fun b hb => by injection hb with hEq; subst hEq; decide)
      (fun b hb => by injection hb with hEq; subst hEq; decide)
  · refine Step.committed _ b2 c2 ?_ (by decide)
    exact fin3_elim
      (fun b hb => by injection hb with hEq; subst hEq; decide)
      (fun b hb => by injection hb with hEq; subst hEq; decide)
      (fun b hb => by injection hb with hEq; subst hEq; decide)
  · refine Step.committed _ b3 c3 ?_ (by decide)
    exact fin3_elim
      (fun b hb => by injection hb with hEq; subst hEq; decide)
      (fun b hb => by injection hb with hEq; subst hEq; decide)
      (fun b hb => by injection hb with hEq; subst hEq; decide)
  · refine Step.committed _ b4 c4 ?_ (by decide)
    exact fin3_elim
      (fun b hb => by injection hb with hEq; subst hEq; decide)
      (fun b hb => by injection hb with hEq; subst hEq; decide)
      (fun b hb => by injection hb with hEq; subst hEq; decide)

private theorem next_committed_preserves
    (ms : Nat → (Fin 3 → Bool)) (bs : Nat → Bids) (committed : Nat → Bool) (cs : Nat → Option Choice)
    (hSteps : ∀ n, Step (ms n) (bs n) (committed n) (cs n) (ms (n + 1)))
    (k n : Nat) (hLe : k ≤ n) (hNoBefore : ∀ j, k ≤ j → j < n → committed j = false) :
    ms n = ms k := by
  induction n with
  | zero =>
    have hEq : k = 0 := by omega
    subst hEq
    rfl
  | succ m ih =>
    by_cases hKm : k = m + 1
    · subst hKm; rfl
    · have hLe' : k ≤ m := by omega
      have hPrev : ms m = ms k := ih hLe' (fun j hj1 hj2 => hNoBefore j hj1 (by omega))
      have hFalse : committed m = false := hNoBefore m hLe' (by omega)
      have hStep := hSteps m
      rw [hFalse] at hStep
      have hEq : ms (m + 1) = ms m := failed_admission_stutters _ _ _ _ hStep
      exact hEq.trans hPrev

private theorem least_committed
    (committed : Nat → Bool) (k n : Nat) (hLe : k ≤ n) (hC : committed n = true) :
    ∃ m, k ≤ m ∧ committed m = true ∧ ∀ j, k ≤ j → j < m → committed j = false := by
  have hAux : ∀ d, ∀ a, committed (a + d) = true →
      ∃ m, a ≤ m ∧ committed m = true ∧ ∀ j, a ≤ j → j < m → committed j = false := by
    intro d
    induction d with
    | zero =>
      intro a hA
      exact ⟨a, Nat.le_refl a, hA, fun j h1 h2 => by omega⟩
    | succ d ih =>
      intro a hAd
      cases hA : committed a with
      | true =>
        exact ⟨a, Nat.le_refl a, hA, fun j h1 h2 => by omega⟩
      | false =>
        have hAd' : committed ((a + 1) + d) = true := by
          have hEq : (a + 1) + d = a + (d + 1) := by omega
          rw [hEq]; exact hAd
        obtain ⟨m, hm1, hm2, hm3⟩ := ih (a + 1) hAd'
        refine ⟨m, by omega, hm2, fun j hj1 hj2 => ?_⟩
        by_cases hJA : j = a
        · subst hJA; exact hA
        · exact hm3 j (by omega) hj2
  have hEq : k + (n - k) = n := by omega
  rw [← hEq] at hC
  exact hAux (n - k) k hC

theorem infinite_opportunities_recur
    (t : Fin 3)
    (ms : Nat → (Fin 3 → Bool))
    (bs : Nat → Bids)
    (committed : Nat → Bool)
    (cs : Nat → Option Choice)
    (hSteps : ∀ n, Step (ms n) (bs n) (committed n) (cs n) (ms (n + 1)))
    (hElig : ∀ n, committed n = true → ∃ bt, slotBid (bs n) t = some bt)
    (hInf : ∀ k, ∃ n, k ≤ n ∧ committed n = true) :
    ∀ k, ∃ n c, k ≤ n ∧ committed n = true ∧ cs n = some c ∧ c.winner.val = t.val := by
  have hBound : ∀ r k, rank (ms k) t ≤ r →
      ∃ n c, k ≤ n ∧ committed n = true ∧ cs n = some c ∧ c.winner.val = t.val := by
    intro r
    induction r with
    | zero =>
      intro k hR
      obtain ⟨n0, hn0Le, hn0C⟩ := hInf k
      obtain ⟨n, hnLe, hnC, hnNone⟩ := least_committed committed k n0 hn0Le hn0C
      have hSame : ms n = ms k := next_committed_preserves ms bs committed cs hSteps k n hnLe hnNone
      have hStep := hSteps n
      rw [hnC] at hStep
      obtain ⟨c, hCs, hCons, hCh, _⟩ := committed_step_inv _ _ _ _ hStep
      by_cases hWin : c.winner.val = t.val
      · exact ⟨n, c, hnLe, hnC, hCs, hWin⟩
      · have hDec := miss_rank_decreases (ms n) (bs n) c t hCons (hElig n hnC) hCh hWin
        rw [hSame] at hDec
        omega
    | succ r ih =>
      intro k hR
      obtain ⟨n0, hn0Le, hn0C⟩ := hInf k
      obtain ⟨n, hnLe, hnC, hnNone⟩ := least_committed committed k n0 hn0Le hn0C
      have hSame : ms n = ms k := next_committed_preserves ms bs committed cs hSteps k n hnLe hnNone
      have hStep := hSteps n
      rw [hnC] at hStep
      obtain ⟨c, hCs, hCons, hCh, hNext⟩ := committed_step_inv _ _ _ _ hStep
      by_cases hWin : c.winner.val = t.val
      · exact ⟨n, c, hnLe, hnC, hCs, hWin⟩
      · have hDec := miss_rank_decreases (ms n) (bs n) c t hCons (hElig n hnC) hCh hWin
        rw [hSame] at hDec
        have hNextR : rank (ms (n + 1)) t ≤ r := by
          rw [hNext, hSame]
          omega
        obtain ⟨m, cm, hmLe, hmC, hmSome, hmWin⟩ := ih (n + 1) hNextR
        exact ⟨m, cm, by omega, hmC, hmSome, hmWin⟩
  intro k
  exact hBound 4 k (rank_le_four (ms k) t)

end Agmi.Fairness
