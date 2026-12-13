namespace Agmi.UpdatePolicy

abbrev U64 := Fin (2 ^ 64)
abbrev I64 := Fin (2 ^ 64)

def i64Bias : Nat := 2 ^ 63

def i64ToInt (x : I64) : Int :=
  (x.val : Int) - (i64Bias : Int)

inductive Version where
  | older
  | equal
  | newer
  deriving DecidableEq, Repr

structure Probe where
  protocol : U64
  version : Version
  sameDigest : Bool
  dirty : Bool
  prerelease : Bool
  metadata : Bool
  sameCommit : Bool
  deriving DecidableEq, Repr

inductive Status where
  | ahead
  | behind
  | other
  deriving DecidableEq, Repr

inductive Merge where
  | invalid
  | installed
  | published
  | other
  deriving DecidableEq, Repr

structure Comparison where
  urlExact : Bool
  baseExact : Bool
  status : Status
  merge : Merge
  aheadBy : Option U64
  behindBy : Option U64
  deriving DecidableEq, Repr

inductive Order where
  | unsupported
  | identical
  | installedNewer
  | dirty
  | unreleased
  | rebuilt
  | versionConflict
  | compare
  | badBinding
  | unverified
  | installedAhead
  | available
  deriving DecidableEq, Repr

inductive Scope where
  | otherPins
  | activeDifferent
  | activeExact
  deriving DecidableEq, Repr

structure Cache where
  scope : Scope
  attemptActive : Bool
  selectedDigest : Bool
  success : Bool
  available : Bool
  checked : I64
  finished : Option I64
  due : I64
  atTime : I64
  deriving DecidableEq, Repr

inductive Notice where
  | hidden
  | stale
  | current
  | available
  deriving DecidableEq, Repr

def optPosU64 (x : Option U64) : Bool :=
  match x with
  | some n => decide (n.val > 0)
  | none => false

def optZeroU64 (x : Option U64) : Bool :=
  match x with
  | some n => n.val == 0
  | none => false

def order (p : Probe) (c : Option Comparison) : Order :=
  if p.protocol.val != 1 then
    Order.unsupported
  else if p.sameDigest then
    Order.identical
  else if p.version == Version.older then
    Order.installedNewer
  else if p.dirty then
    Order.dirty
  else if p.prerelease || p.metadata then
    Order.unreleased
  else if p.sameCommit then
    Order.rebuilt
  else if p.version == Version.equal then
    Order.versionConflict
  else
    match c with
    | none => Order.compare
    | some cmp =>
      if !cmp.urlExact || !cmp.baseExact || cmp.merge == Merge.invalid then
        Order.badBinding
      else if cmp.status == Status.ahead && cmp.merge == Merge.installed &&
          optPosU64 cmp.aheadBy && optZeroU64 cmp.behindBy then
        Order.available
      else if cmp.status == Status.behind && cmp.merge == Merge.published &&
          optZeroU64 cmp.aheadBy && optPosU64 cmp.behindBy then
        Order.installedAhead
      else
        Order.unverified

def visibleScope (c : Cache) : Bool :=
  match c.scope with
  | Scope.otherPins => false
  | Scope.activeDifferent => c.selectedDigest
  | Scope.activeExact => true

def freshChronology (c : Cache) : Bool :=
  match c.finished with
  | none => false
  | some f =>
    decide (0 < i64ToInt c.checked) &&
    decide (i64ToInt c.checked ≤ i64ToInt f) &&
    decide (i64ToInt f ≤ i64ToInt c.atTime) &&
    decide (i64ToInt c.atTime < i64ToInt c.due)

def notice (c : Cache) : Notice :=
  if !visibleScope c then
    Notice.hidden
  else if !(c.attemptActive && c.success && freshChronology c) then
    Notice.stale
  else if !c.selectedDigest && c.available then
    Notice.available
  else
    Notice.current

def EligibleProbe (p : Probe) : Prop :=
  p.protocol.val = 1 ∧
  p.sameDigest = false ∧
  p.version = Version.newer ∧
  p.dirty = false ∧
  p.prerelease = false ∧
  p.metadata = false ∧
  p.sameCommit = false

def ExactForward (cmp : Comparison) : Prop :=
  cmp.urlExact = true ∧
  cmp.baseExact = true ∧
  cmp.status = Status.ahead ∧
  cmp.merge = Merge.installed ∧
  (∃ n : U64, cmp.aheadBy = some n ∧ n.val > 0) ∧
  cmp.behindBy = some ⟨0, by decide⟩

def ExactInverse (cmp : Comparison) : Prop :=
  cmp.urlExact = true ∧
  cmp.baseExact = true ∧
  cmp.status = Status.behind ∧
  cmp.merge = Merge.published ∧
  cmp.aheadBy = some ⟨0, by decide⟩ ∧
  (∃ n : U64, cmp.behindBy = some n ∧ n.val > 0)

def IsTerminal (o : Order) : Prop :=
  o ≠ Order.compare

def CompatibleScope (c : Cache) : Prop :=
  c.scope = Scope.activeExact ∨ (c.scope = Scope.activeDifferent ∧ c.selectedDigest = true)

def FreshTime (c : Cache) : Prop :=
  ∃ f : I64,
    c.finished = some f ∧
    0 < i64ToInt c.checked ∧
    i64ToInt c.checked ≤ i64ToInt f ∧
    i64ToInt f ≤ i64ToInt c.atTime ∧
    i64ToInt c.atTime < i64ToInt c.due

private theorem optPosU64_iff (x : Option U64) :
    optPosU64 x = true ↔ ∃ n : U64, x = some n ∧ n.val > 0 := by
  cases x with
  | none =>
    simp [optPosU64]
  | some n =>
    simp [optPosU64]

private theorem optZeroU64_iff (x : Option U64) :
    optZeroU64 x = true ↔ x = some ⟨0, by decide⟩ := by
  cases x with
  | none =>
    simp [optZeroU64]
  | some n =>
    constructor
    · intro h
      simp only [optZeroU64, beq_iff_eq] at h
      congr 1
      exact Fin.ext h
    · intro h
      injection h with hEq
      subst hEq
      rfl

private theorem visibleScope_iff (c : Cache) :
    visibleScope c = true ↔ CompatibleScope c := by
  unfold visibleScope CompatibleScope
  cases c.scope <;> simp

private theorem freshChronology_iff (c : Cache) :
    freshChronology c = true ↔ FreshTime c := by
  unfold freshChronology FreshTime
  cases h : c.finished with
  | none =>
    simp
  | some f =>
    simp [Bool.and_eq_true, decide_eq_true_eq, and_assoc]

private theorem order_of_eligible (p : Probe) (c : Option Comparison) (h : EligibleProbe p) :
    order p c =
      match c with
      | none => Order.compare
      | some cmp =>
        if !cmp.urlExact || !cmp.baseExact || cmp.merge == Merge.invalid then
          Order.badBinding
        else if cmp.status == Status.ahead && cmp.merge == Merge.installed &&
            optPosU64 cmp.aheadBy && optZeroU64 cmp.behindBy then
          Order.available
        else if cmp.status == Status.behind && cmp.merge == Merge.published &&
            optZeroU64 cmp.aheadBy && optPosU64 cmp.behindBy then
          Order.installedAhead
        else
          Order.unverified := by
  rcases h with ⟨hProto, hDig, hVer, hDirty, hPre, hMeta, hCommit⟩
  unfold order
  simp [hProto, hDig, hVer, hDirty, hPre, hMeta, hCommit]

private theorem order_precheck_or_eligible (p : Probe) :
    EligibleProbe p ∨
    (∃ r : Order,
      r ≠ Order.compare ∧
      r ≠ Order.badBinding ∧
      r ≠ Order.unverified ∧
      r ≠ Order.installedAhead ∧
      r ≠ Order.available ∧
      ∀ c : Option Comparison, order p c = r) := by
  by_cases hProto : p.protocol.val = 1
  · cases hDig : p.sameDigest with
    | true =>
      refine Or.inr ⟨Order.identical, by decide, by decide, by decide, by decide, by decide, ?_⟩
      intro c; unfold order; simp [hProto, hDig]
    | false =>
      cases hVer : p.version with
      | older =>
        refine Or.inr ⟨Order.installedNewer, by decide, by decide, by decide, by decide, by decide, ?_⟩
        intro c; unfold order; simp [hProto, hDig, hVer]
      | equal =>
        cases hDirty : p.dirty with
        | true =>
          refine Or.inr ⟨Order.dirty, by decide, by decide, by decide, by decide, by decide, ?_⟩
          intro c; unfold order; simp [hProto, hDig, hVer, hDirty]
        | false =>
          cases hPre : p.prerelease with
          | true =>
            refine Or.inr ⟨Order.unreleased, by decide, by decide, by decide, by decide, by decide, ?_⟩
            intro c; unfold order; simp [hProto, hDig, hVer, hDirty, hPre]
          | false =>
            cases hMeta : p.metadata with
            | true =>
              refine Or.inr ⟨Order.unreleased, by decide, by decide, by decide, by decide, by decide, ?_⟩
              intro c; unfold order; simp [hProto, hDig, hVer, hDirty, hPre, hMeta]
            | false =>
              cases hCommit : p.sameCommit with
              | true =>
                refine Or.inr ⟨Order.rebuilt, by decide, by decide, by decide, by decide, by decide, ?_⟩
                intro c; unfold order; simp [hProto, hDig, hVer, hDirty, hPre, hMeta, hCommit]
              | false =>
                refine Or.inr ⟨Order.versionConflict, by decide, by decide, by decide, by decide, by decide, ?_⟩
                intro c; unfold order; simp [hProto, hDig, hVer, hDirty, hPre, hMeta, hCommit]
      | newer =>
        cases hDirty : p.dirty with
        | true =>
          refine Or.inr ⟨Order.dirty, by decide, by decide, by decide, by decide, by decide, ?_⟩
          intro c; unfold order; simp [hProto, hDig, hVer, hDirty]
        | false =>
          cases hPre : p.prerelease with
          | true =>
            refine Or.inr ⟨Order.unreleased, by decide, by decide, by decide, by decide, by decide, ?_⟩
            intro c; unfold order; simp [hProto, hDig, hVer, hDirty, hPre]
          | false =>
            cases hMeta : p.metadata with
            | true =>
              refine Or.inr ⟨Order.unreleased, by decide, by decide, by decide, by decide, by decide, ?_⟩
              intro c; unfold order; simp [hProto, hDig, hVer, hDirty, hPre, hMeta]
            | false =>
              cases hCommit : p.sameCommit with
              | true =>
                refine Or.inr ⟨Order.rebuilt, by decide, by decide, by decide, by decide, by decide, ?_⟩
                intro c; unfold order; simp [hProto, hDig, hVer, hDirty, hPre, hMeta, hCommit]
              | false =>
                exact Or.inl ⟨hProto, hDig, hVer, hDirty, hPre, hMeta, hCommit⟩
  · refine Or.inr ⟨Order.unsupported, by decide, by decide, by decide, by decide, by decide, ?_⟩
    intro c
    unfold order
    have hNe : (p.protocol.val != 1) = true := bne_iff_ne.mpr hProto
    simp [hNe]

theorem unsupported_precedes_identity (p : Probe) (c : Option Comparison)
    (hProto : p.protocol.val ≠ 1) :
    order p c = Order.unsupported := by
  unfold order
  have hNe : (p.protocol.val != 1) = true := bne_iff_ne.mpr hProto
  simp [hNe]

theorem identical_never_replaces (p : Probe) (c : Option Comparison)
    (hProto : p.protocol.val = 1) (hSame : p.sameDigest = true) :
    order p c = Order.identical ∧ order p c ≠ Order.available ∧ order p c ≠ Order.compare := by
  have hEq : order p c = Order.identical := by
    unfold order
    simp [hProto, hSame]
  refine ⟨hEq, ?_, ?_⟩
  · rw [hEq]; decide
  · rw [hEq]; decide

theorem older_dirty_unreleased_preserved (p : Probe) (c : Option Comparison)
    (hProto : p.protocol.val = 1) (hNotSame : p.sameDigest = false) :
    (p.version = Version.older → order p c = Order.installedNewer) ∧
    (p.version ≠ Version.older → p.dirty = true → order p c = Order.dirty) ∧
    (p.version ≠ Version.older → p.dirty = false → (p.prerelease = true ∨ p.metadata = true) →
      order p c = Order.unreleased) ∧
    ((p.version = Version.older ∨ p.dirty = true ∨ p.prerelease = true ∨ p.metadata = true) →
      order p c ≠ Order.compare ∧ order p c ≠ Order.available) := by
  have hOlder : p.version = Version.older → order p c = Order.installedNewer := by
    intro hV
    unfold order
    simp [hProto, hNotSame, hV]
  have hDirty : p.version ≠ Version.older → p.dirty = true → order p c = Order.dirty := by
    intro hV hD
    unfold order
    have hVb : (p.version == Version.older) = false := beq_false_of_ne hV
    simp [hProto, hNotSame, hVb, hD]
  have hUnrel : p.version ≠ Version.older → p.dirty = false →
      (p.prerelease = true ∨ p.metadata = true) → order p c = Order.unreleased := by
    intro hV hD hPM
    unfold order
    have hVb : (p.version == Version.older) = false := beq_false_of_ne hV
    rcases hPM with hP | hM
    · simp [hProto, hNotSame, hVb, hD, hP]
    · simp [hProto, hNotSame, hVb, hD, hM]
  refine ⟨hOlder, hDirty, hUnrel, ?_⟩
  intro hAny
  by_cases hV : p.version = Version.older
  · rw [hOlder hV]; exact ⟨by decide, by decide⟩
  · cases hD : p.dirty with
    | true =>
      rw [hDirty hV hD]; exact ⟨by decide, by decide⟩
    | false =>
      rcases hAny with hVo | hDt | hP | hM
      · exact False.elim (hV hVo)
      · rw [hD] at hDt; cases hDt
      · rw [hUnrel hV hD (Or.inl hP)]; exact ⟨by decide, by decide⟩
      · rw [hUnrel hV hD (Or.inr hM)]; exact ⟨by decide, by decide⟩

theorem same_commit_no_rebuild (p : Probe) (c : Option Comparison)
    (hCommit : p.sameCommit = true) :
    order p c ≠ Order.compare ∧ order p c ≠ Order.available ∧
    (p.protocol.val = 1 → p.sameDigest = false → p.version ≠ Version.older →
      p.dirty = false → p.prerelease = false → p.metadata = false →
      order p c = Order.rebuilt) := by
  refine ⟨?_, ?_, ?_⟩
  · rcases order_precheck_or_eligible p with hElig | ⟨r, hCmp, _, _, _, _, hEq⟩
    · have hFalse := hElig.2.2.2.2.2.2
      rw [hCommit] at hFalse
      cases hFalse
    · rw [hEq c]; exact hCmp
  · rcases order_precheck_or_eligible p with hElig | ⟨r, _, _, _, _, hAv, hEq⟩
    · have hFalse := hElig.2.2.2.2.2.2
      rw [hCommit] at hFalse
      cases hFalse
    · rw [hEq c]; exact hAv
  · intro hProto hDig hVer hDirty hPre hMeta
    unfold order
    have hVb : (p.version == Version.older) = false := beq_false_of_ne hVer
    simp [hProto, hDig, hVb, hDirty, hPre, hMeta, hCommit]

theorem equal_version_no_replacement (p : Probe) (c : Option Comparison)
    (hEq : p.version = Version.equal) :
    order p c ≠ Order.compare ∧ order p c ≠ Order.available ∧
    (p.protocol.val = 1 → p.sameDigest = false → p.dirty = false →
      p.prerelease = false → p.metadata = false → p.sameCommit = false →
      order p c = Order.versionConflict) := by
  refine ⟨?_, ?_, ?_⟩
  · rcases order_precheck_or_eligible p with hElig | ⟨r, hCmp, _, _, _, _, hOrd⟩
    · have hNew := hElig.2.2.1
      rw [hEq] at hNew
      cases hNew
    · rw [hOrd c]; exact hCmp
  · rcases order_precheck_or_eligible p with hElig | ⟨r, _, _, _, _, hAv, hOrd⟩
    · have hNew := hElig.2.2.1
      rw [hEq] at hNew
      cases hNew
    · rw [hOrd c]; exact hAv
  · intro hProto hDig hDirty hPre hMeta hCommit
    unfold order
    simp [hProto, hDig, hEq, hDirty, hPre, hMeta, hCommit]

theorem compare_requires_strict_successor (p : Probe) :
    order p none = Order.compare ↔ EligibleProbe p := by
  constructor
  · intro h
    rcases order_precheck_or_eligible p with hElig | ⟨r, hCmp, _, _, _, _, hOrd⟩
    · exact hElig
    · rw [hOrd none] at h
      exact False.elim (hCmp h)
  · intro hElig
    rw [order_of_eligible p none hElig]

theorem available_iff_exact_descendant (p : Probe) (c : Option Comparison) :
    order p c = Order.available ↔ EligibleProbe p ∧ ∃ cmp, c = some cmp ∧ ExactForward cmp := by
  constructor
  · intro h
    rcases order_precheck_or_eligible p with hElig | ⟨r, _, _, _, _, hAv, hOrd⟩
    · rw [order_of_eligible p c hElig] at h
      cases c with
      | none =>
        cases h
      | some cmp =>
        refine ⟨hElig, cmp, rfl, ?_⟩
        dsimp only at h
        by_cases hBad : (!cmp.urlExact || !cmp.baseExact || cmp.merge == Merge.invalid) = true
        · simp [hBad] at h
        · simp only [hBad, Bool.false_eq_true, ↓reduceIte] at h
          by_cases hFwd : (cmp.status == Status.ahead && cmp.merge == Merge.installed &&
              optPosU64 cmp.aheadBy && optZeroU64 cmp.behindBy) = true
          · simp only [Bool.or_eq_true, Bool.not_eq_true', beq_iff_eq, not_or] at hBad
            simp only [Bool.and_eq_true, beq_iff_eq] at hFwd
            have hUrl : cmp.urlExact = true := by
              cases hu : cmp.urlExact
              · exact False.elim (hBad.1.1 hu)
              · rfl
            have hBase : cmp.baseExact = true := by
              cases hb : cmp.baseExact
              · exact False.elim (hBad.1.2 hb)
              · rfl
            exact ⟨hUrl, hBase, hFwd.1.1.1, hFwd.1.1.2, (optPosU64_iff _).1 hFwd.1.2,
              (optZeroU64_iff _).1 hFwd.2⟩
          · simp only [hFwd, Bool.false_eq_true, ↓reduceIte] at h
            by_cases hInv : (cmp.status == Status.behind && cmp.merge == Merge.published &&
                optZeroU64 cmp.aheadBy && optPosU64 cmp.behindBy) = true
            · simp [hInv] at h
            · simp [hInv] at h
    · rw [hOrd c] at h
      exact False.elim (hAv h)
  · intro ⟨hElig, cmp, hc, hUrl, hBase, hSt, hM, hAh, hBh⟩
    subst hc
    rw [order_of_eligible p (some cmp) hElig]
    have hAhB : optPosU64 cmp.aheadBy = true := (optPosU64_iff _).2 hAh
    have hBhB : optZeroU64 cmp.behindBy = true := (optZeroU64_iff _).2 hBh
    simp [hUrl, hBase, hSt, hM, hAhB, hBhB]

theorem inverse_requires_exact_ancestry (p : Probe) (c : Option Comparison) :
    order p c = Order.installedAhead ↔ EligibleProbe p ∧ ∃ cmp, c = some cmp ∧ ExactInverse cmp := by
  constructor
  · intro h
    rcases order_precheck_or_eligible p with hElig | ⟨r, _, _, _, hInvNe, _, hOrd⟩
    · rw [order_of_eligible p c hElig] at h
      cases c with
      | none =>
        cases h
      | some cmp =>
        refine ⟨hElig, cmp, rfl, ?_⟩
        dsimp only at h
        by_cases hBad : (!cmp.urlExact || !cmp.baseExact || cmp.merge == Merge.invalid) = true
        · simp [hBad] at h
        · simp only [hBad, Bool.false_eq_true, ↓reduceIte] at h
          by_cases hFwd : (cmp.status == Status.ahead && cmp.merge == Merge.installed &&
              optPosU64 cmp.aheadBy && optZeroU64 cmp.behindBy) = true
          · simp [hFwd] at h
          · simp only [hFwd, Bool.false_eq_true, ↓reduceIte] at h
            by_cases hInv : (cmp.status == Status.behind && cmp.merge == Merge.published &&
                optZeroU64 cmp.aheadBy && optPosU64 cmp.behindBy) = true
            · simp only [Bool.or_eq_true, Bool.not_eq_true', beq_iff_eq, not_or] at hBad
              simp only [Bool.and_eq_true, beq_iff_eq] at hInv
              have hUrl : cmp.urlExact = true := by
                cases hu : cmp.urlExact
                · exact False.elim (hBad.1.1 hu)
                · rfl
              have hBase : cmp.baseExact = true := by
                cases hb : cmp.baseExact
                · exact False.elim (hBad.1.2 hb)
                · rfl
              exact ⟨hUrl, hBase, hInv.1.1.1, hInv.1.1.2, (optZeroU64_iff _).1 hInv.1.2,
                (optPosU64_iff _).1 hInv.2⟩
            · simp [hInv] at h
    · rw [hOrd c] at h
      exact False.elim (hInvNe h)
  · intro ⟨hElig, cmp, hc, hUrl, hBase, hSt, hM, hAh, hBh⟩
    subst hc
    rw [order_of_eligible p (some cmp) hElig]
    have hAhB : optZeroU64 cmp.aheadBy = true := (optZeroU64_iff _).2 hAh
    have hBhB : optPosU64 cmp.behindBy = true := (optPosU64_iff _).2 hBh
    simp [hUrl, hBase, hSt, hM, hAhB, hBhB]

theorem bad_compare_never_available (p : Probe) (c : Option Comparison) :
    (c = none → order p c ≠ Order.available) ∧
    (∀ cmp, c = some cmp → (cmp.urlExact = false ∨ cmp.baseExact = false ∨ cmp.merge = Merge.invalid) →
      order p c ≠ Order.available ∧ (EligibleProbe p → order p c = Order.badBinding)) ∧
    (∀ cmp, c = some cmp → ¬ExactForward cmp → order p c ≠ Order.available) := by
  refine ⟨?_, ?_, ?_⟩
  · intro hNone hAv
    obtain ⟨_, cmp, hc, _⟩ := (available_iff_exact_descendant p c).1 hAv
    rw [hNone] at hc
    cases hc
  · intro cmp hc hBad
    refine ⟨?_, ?_⟩
    · intro hAv
      obtain ⟨_, cmp', hc', hUrl, hBase, _, hM, _, _⟩ := (available_iff_exact_descendant p c).1 hAv
      rw [hc] at hc'
      injection hc' with hEq
      subst hEq
      rcases hBad with hU | hB | hInv
      · rw [hUrl] at hU; cases hU
      · rw [hBase] at hB; cases hB
      · rw [hM] at hInv; cases hInv
    · intro hElig
      subst hc
      rw [order_of_eligible p (some cmp) hElig]
      rcases hBad with hU | hB | hInv
      · simp [hU]
      · simp [hB]
      · simp [hInv]
  · intro cmp hc hNotFwd hAv
    obtain ⟨_, cmp', hc', hFwd⟩ := (available_iff_exact_descendant p c).1 hAv
    rw [hc] at hc'
    injection hc' with hEq
    subst hEq
    exact hNotFwd hFwd

theorem foreign_pins_hide_good (c : Cache) :
    (c.scope = Scope.otherPins → notice c = Notice.hidden) ∧
    (c.scope = Scope.activeDifferent → c.selectedDigest = false → notice c = Notice.hidden) := by
  constructor
  · intro hSc
    unfold notice visibleScope
    simp [hSc]
  · intro hSc hDig
    unfold notice visibleScope
    simp [hSc, hDig]

theorem fresh_requires_active_success_and_time (c : Cache)
    (hFresh : notice c = Notice.current ∨ notice c = Notice.available) :
    CompatibleScope c ∧
    c.attemptActive = true ∧
    c.success = true ∧
    FreshTime c ∧
    (notice c = Notice.available →
      c.scope = Scope.activeExact ∧ c.selectedDigest = false ∧ c.available = true) := by
  unfold notice at hFresh
  cases hVis : visibleScope c with
  | false =>
    simp [hVis] at hFresh
  | true =>
    simp only [hVis, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hFresh
    cases hCond : (c.attemptActive && c.success && freshChronology c) with
    | false =>
      simp [hCond] at hFresh
    | true =>
      have hScope : CompatibleScope c := (visibleScope_iff c).1 hVis
      have hParts : (c.attemptActive = true ∧ c.success = true) ∧ freshChronology c = true := by
        simpa [Bool.and_eq_true] using hCond
      refine ⟨hScope, hParts.1.1, hParts.1.2, (freshChronology_iff c).1 hParts.2, ?_⟩
      intro hAv
      unfold notice at hAv
      simp only [hVis, hCond, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hAv
      cases hDig : c.selectedDigest with
      | true =>
        simp [hDig] at hAv
      | false =>
        cases hAvail : c.available with
        | false =>
          simp [hDig, hAvail] at hAv
        | true =>
          rcases hScope with hExact | ⟨_, hSelT⟩
          · exact ⟨hExact, rfl, rfl⟩
          · rw [hDig] at hSelT
            cases hSelT

theorem selected_digest_never_offers_self (c : Cache) (hSel : c.selectedDigest = true) :
    notice c ≠ Notice.available := by
  intro hAv
  have h := (fresh_requires_active_success_and_time c (Or.inr hAv)).2.2.2.2 hAv
  have hFalse := h.2.1
  rw [hSel] at hFalse
  cases hFalse

theorem failed_or_elapsed_never_fresh (c : Cache)
    (hBad :
      c.attemptActive = false ∨
      c.success = false ∨
      c.finished = none ∨
      i64ToInt c.checked ≤ 0 ∨
      (∃ f, c.finished = some f ∧ i64ToInt f < i64ToInt c.checked) ∨
      (∃ f, c.finished = some f ∧ i64ToInt c.atTime < i64ToInt f) ∨
      i64ToInt c.due ≤ i64ToInt c.atTime) :
    notice c ≠ Notice.current ∧ notice c ≠ Notice.available := by
  have hNotFresh : ¬(notice c = Notice.current ∨ notice c = Notice.available) := by
    intro hFresh
    obtain ⟨_, hAct, hSucc, ⟨f, hFin, hPos, hLe1, hLe2, hLtDue⟩, _⟩ :=
      fresh_requires_active_success_and_time c hFresh
    rcases hBad with hActF | hSuccF | hFinN | hNonPos | ⟨f', hFin', hLt1⟩ | ⟨f', hFin', hLt2⟩ | hDue
    · rw [hAct] at hActF; cases hActF
    · rw [hSucc] at hSuccF; cases hSuccF
    · rw [hFin] at hFinN; cases hFinN
    · omega
    · rw [hFin] at hFin'; injection hFin' with hEq; subst hEq; omega
    · rw [hFin] at hFin'; injection hFin' with hEq; subst hEq; omega
    · omega
  exact ⟨fun h => hNotFresh (Or.inl h), fun h => hNotFresh (Or.inr h)⟩

theorem comparison_finishes_in_two_steps (p : Probe) :
    (IsTerminal (order p none) ∧ ∀ cmp, order p (some cmp) = order p none) ∨
    (order p none = Order.compare ∧ ∀ cmp, IsTerminal (order p (some cmp))) := by
  rcases order_precheck_or_eligible p with hElig | ⟨r, hCmp, _, _, _, _, hOrd⟩
  · refine Or.inr ⟨(compare_requires_strict_successor p).2 hElig, ?_⟩
    intro cmp
    unfold IsTerminal
    rw [order_of_eligible p (some cmp) hElig]
    dsimp only
    split
    · decide
    · split
      · decide
      · split
        · decide
        · decide
  · refine Or.inl ⟨?_, ?_⟩
    · unfold IsTerminal
      rw [hOrd none]
      exact hCmp
    · intro cmp
      rw [hOrd (some cmp), hOrd none]

theorem eligible_successor_reachable (p : Probe) (hElig : EligibleProbe p) :
    order p none = Order.compare ∧
    (∀ cmp, ExactForward cmp → order p (some cmp) = Order.available) ∧
    (∃ cmp, ExactForward cmp ∧ order p (some cmp) = Order.available) := by
  have hCmp : order p none = Order.compare := (compare_requires_strict_successor p).2 hElig
  have hAll : ∀ cmp, ExactForward cmp → order p (some cmp) = Order.available := by
    intro cmp hFwd
    exact (available_iff_exact_descendant p (some cmp)).2 ⟨hElig, cmp, rfl, hFwd⟩
  let witness : Comparison := {
    urlExact := true
    baseExact := true
    status := Status.ahead
    merge := Merge.installed
    aheadBy := some ⟨1, by decide⟩
    behindBy := some ⟨0, by decide⟩
  }
  have hWitness : ExactForward witness :=
    ⟨rfl, rfl, rfl, rfl, ⟨⟨1, by decide⟩, rfl, by decide⟩, rfl⟩
  exact ⟨hCmp, hAll, witness, hWitness, hAll witness hWitness⟩

theorem fresh_good_visible_until_due (c : Cache) (f : I64)
    (hScope : CompatibleScope c)
    (hAct : c.attemptActive = true)
    (hSucc : c.success = true)
    (hFin : c.finished = some f)
    (hChkPos : 0 < i64ToInt c.checked)
    (hChkLe : i64ToInt c.checked ≤ i64ToInt f)
    (hFinLtDue : i64ToInt f < i64ToInt c.due) :
    notice { c with atTime := f } =
      (if !c.selectedDigest && c.available then Notice.available else Notice.current) ∧
    (∀ t : I64, i64ToInt f ≤ i64ToInt t → i64ToInt t < i64ToInt c.due →
      notice { c with atTime := t } =
        if !c.selectedDigest && c.available then Notice.available else Notice.current) ∧
    (∀ t : I64, i64ToInt c.due ≤ i64ToInt t →
      notice { c with atTime := t } = Notice.stale) := by
  have hInterval :
      ∀ t : I64, i64ToInt f ≤ i64ToInt t → i64ToInt t < i64ToInt c.due →
        notice { c with atTime := t } =
          if !c.selectedDigest && c.available then Notice.available else Notice.current := by
    intro t hFt hTDue
    have hVis : visibleScope { c with atTime := t } = true := by
      rw [visibleScope_iff]
      exact hScope
    have hChrono : freshChronology { c with atTime := t } = true := by
      rw [freshChronology_iff]
      exact ⟨f, hFin, hChkPos, hChkLe, hFt, hTDue⟩
    unfold notice
    rw [hVis, hChrono]
    simp [hAct, hSucc]
  refine ⟨hInterval f (Int.le_refl _) hFinLtDue, hInterval, ?_⟩
  intro t hDueLe
  have hVis : visibleScope { c with atTime := t } = true := by
    rw [visibleScope_iff]
    exact hScope
  have hChrono : freshChronology { c with atTime := t } = false := by
    cases hC : freshChronology { c with atTime := t } with
    | false => rfl
    | true =>
      obtain ⟨_, _, _, _, _, hLt⟩ := (freshChronology_iff _).1 hC
      simp only at hLt
      omega
  unfold notice
  rw [hVis, hChrono]
  simp

end Agmi.UpdatePolicy
