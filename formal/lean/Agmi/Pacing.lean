namespace Agmi.Pacing

abbrev U64 := Fin (2 ^ 64)
abbrev U32 := Fin (2 ^ 32)
abbrev I64 := Fin (2 ^ 64)

def i64Bias : Nat := 2 ^ 63
def i64MaxInt : Int := (2 ^ 63 : Int) - 1
def i64MinInt : Int := -(2 ^ 63 : Int)
def u64Max : Nat := 2 ^ 64 - 1
def maxIdleExtensionSeconds : U64 := ⟨15, by decide⟩
def freshnessMarginSeconds : U64 := ⟨15, by decide⟩

def i64ToInt (x : I64) : Int :=
  (x.val : Int) - (i64Bias : Int)

def intToI64Sat (z : Int) : I64 :=
  if z ≥ i64MaxInt then
    ⟨2 ^ 64 - 1, by decide⟩
  else if z ≤ i64MinInt then
    ⟨0, by decide⟩
  else
    let n : Nat := (z + (i64Bias : Int)).toNat
    if h : n < 2 ^ 64 then ⟨n, h⟩ else ⟨2 ^ 64 - 1, by decide⟩

def u64SatAdd (a b : U64) : U64 :=
  if h : a.val + b.val < 2 ^ 64 then
    ⟨a.val + b.val, h⟩
  else
    ⟨u64Max, by decide⟩

def u64SatSub (a b : U64) : U64 :=
  ⟨a.val - b.val, by omega⟩

def u64Min (a b : U64) : U64 :=
  if a.val ≤ b.val then a else b

def i64MinVal (a b : I64) : I64 :=
  if a.val ≤ b.val then a else b

def i64MaxVal (a b : I64) : I64 :=
  if a.val ≥ b.val then a else b

def i64SatAdd (a b : I64) : I64 :=
  intToI64Sat (i64ToInt a + i64ToInt b)

def satI64 (v : U64) : I64 :=
  if h : v.val > (2 ^ 63 - 1) then
    ⟨2 ^ 64 - 1, by decide⟩
  else
    ⟨v.val + i64Bias, by unfold i64Bias; omega⟩

def halfAgeCap (maxAge : U64) : U64 :=
  let h := maxAge.val / 2
  if h < 1 then ⟨1, by decide⟩ else ⟨h, by omega⟩

inductive ReadPurpose where
  | ordinary
  | targeted
  deriving DecidableEq, Repr

structure BaseCadence where
  delay : U64
  maxDelay : U64
  spreadWindow : U64
  deriving DecidableEq, Repr

structure DurableDeadlineInput where
  persistedNextAt : I64
  lastSuccessAt : Option I64
  backoffFailures : U32
  backoffNextAt : I64
  serverNotBefore : I64
  maxCeilingSeconds : U64
  deriving DecidableEq, Repr

structure ExtensionCapInput where
  poll : U64
  maxAge : U64
  jitter : U64
  configuredCap : U64
  baseDelay : U64
  cycleFloorCap : U64
  participationRemaining : Option U64
  eligible : Bool
  deriving DecidableEq, Repr

def optionalExtensionCap (input : ExtensionCapInput) : U64 :=
  if !input.eligible then
    ⟨0, by decide⟩
  else
    let hard := u64Min input.configuredCap maxIdleExtensionSeconds
    let pollJitter := u64SatSub (u64SatAdd input.poll input.jitter) input.baseDelay
    let freshness := u64SatSub (u64SatSub (u64SatSub input.maxAge freshnessMarginSeconds) ⟨1, by decide⟩) input.baseDelay
    let cycleFloor := u64SatSub input.cycleFloorCap input.baseDelay
    let participation :=
      match input.participationRemaining with
      | none => ⟨u64Max, by decide⟩
      | some rem => u64SatSub (u64SatSub rem ⟨1, by decide⟩) input.baseDelay
    u64Min (u64Min (u64Min hard pollJitter) (u64Min freshness cycleFloor)) participation

def ordinarySpreadWindow (poll maxAge jitter : U64) : U64 :=
  let half := halfAgeCap maxAge
  let base := u64Min poll half
  let quarter : U64 := ⟨maxAge.val / 4, by omega⟩
  let headroom := u64SatSub (u64SatSub maxAge base) ⟨2, by decide⟩
  u64Min (u64Min jitter quarter) headroom

def baseCadence (poll maxAge jitter : U64) (purpose : ReadPurpose) (rawStagger : U64) : BaseCadence :=
  let half := halfAgeCap maxAge
  match purpose with
  | ReadPurpose.targeted =>
    let stagger := u64Min rawStagger jitter
    let delay := u64Min (u64SatAdd poll stagger) half
    let maxDelay := u64Min (u64SatAdd poll jitter) half
    { delay := delay, maxDelay := maxDelay, spreadWindow := jitter }
  | ReadPurpose.ordinary =>
    let base := u64Min poll half
    let win := ordinarySpreadWindow poll maxAge jitter
    let stagger := u64Min rawStagger win
    let delay := u64SatAdd base stagger
    let maxDelay := u64SatAdd base win
    { delay := delay, maxDelay := maxDelay, spreadWindow := win }

def discoveryFailureBase (configured poll maxAge : U64) (ordinary : Bool) : U64 :=
  if ordinary then
    let nominal := u64Min poll (halfAgeCap maxAge)
    if configured.val ≥ nominal.val then configured else nominal
  else
    configured

def i64One : I64 := ⟨i64Bias + 1, by unfold i64Bias; decide⟩

def clampDurableDeadline (input : DurableDeadlineInput) : I64 :=
  let localVal :=
    if input.backoffFailures.val > 0 then
      input.backoffNextAt
    else
      let ceiling := satI64 input.maxCeilingSeconds
      let clamped :=
        match input.lastSuccessAt with
        | none => input.persistedNextAt
        | some atTs =>
          let bound := i64SatAdd (i64SatAdd atTs ceiling) i64One
          i64MinVal input.persistedNextAt bound
      i64MaxVal clamped input.backoffNextAt
  i64MaxVal localVal input.serverNotBefore

-- Helpers (private so theorem inventory stays exact)

private theorem u64Min_val (a b : U64) : (u64Min a b).val = min a.val b.val := by
  unfold u64Min
  split <;> omega

private theorem u64SatAdd_val (a b : U64) : (u64SatAdd a b).val = min (a.val + b.val) u64Max := by
  unfold u64SatAdd u64Max
  split <;> dsimp <;> omega

private theorem u64SatSub_val (a b : U64) : (u64SatSub a b).val = a.val - b.val := rfl

private theorem halfAgeCap_val (maxAge : U64) : (halfAgeCap maxAge).val = max 1 (maxAge.val / 2) := by
  unfold halfAgeCap
  dsimp
  split <;> dsimp <;> omega

private theorem i64MinVal_val (a b : I64) : (i64MinVal a b).val = min a.val b.val := by
  unfold i64MinVal
  split <;> omega

private theorem i64MaxVal_val (a b : I64) : (i64MaxVal a b).val = max a.val b.val := by
  unfold i64MaxVal
  split <;> omega

private theorem i64ToInt_le_iff (a b : I64) : i64ToInt a ≤ i64ToInt b ↔ a.val ≤ b.val := by
  unfold i64ToInt
  omega

-- Wave 1 Public Theorems (7)

theorem targeted_matches_half_age_cap
    (poll maxAge jitter rawStagger : U64) :
    let out := baseCadence poll maxAge jitter ReadPurpose.targeted rawStagger
    out.delay.val ≤ out.maxDelay.val ∧
    out.maxDelay.val ≤ (halfAgeCap maxAge).val ∧
    (rawStagger.val ≤ jitter.val →
      out.delay = u64Min (u64SatAdd poll rawStagger) (halfAgeCap maxAge)) := by
  dsimp [baseCadence]
  refine ⟨?_, ?_, ?_⟩
  · rw [u64Min_val, u64Min_val, u64SatAdd_val, u64SatAdd_val, u64Min_val]
    omega
  · rw [u64Min_val]
    omega
  · intro hle
    have hmin : u64Min rawStagger jitter = rawStagger := by
      unfold u64Min
      simp [hle]
    rw [hmin]

theorem ordinary_delay_bounded_by_max_delay
    (poll maxAge jitter rawStagger : U64) :
    let out := baseCadence poll maxAge jitter ReadPurpose.ordinary rawStagger
    let base := u64Min poll (halfAgeCap maxAge)
    base.val ≤ out.delay.val ∧ out.delay.val ≤ out.maxDelay.val := by
  dsimp [baseCadence]
  have hbase_le : (u64Min poll (halfAgeCap maxAge)).val ≤ max 1 (maxAge.val / 2) := by
    rw [u64Min_val, halfAgeCap_val]
    omega
  have hwin_le : (ordinarySpreadWindow poll maxAge jitter).val ≤ maxAge.val / 4 := by
    unfold ordinarySpreadWindow
    rw [u64Min_val, u64Min_val]
    dsimp
    omega
  have hst_le : (u64Min rawStagger (ordinarySpreadWindow poll maxAge jitter)).val ≤
      (ordinarySpreadWindow poll maxAge jitter).val := by
    rw [u64Min_val]
    omega
  have hmax : maxAge.val < 2 ^ 64 := maxAge.isLt
  rw [u64SatAdd_val, u64SatAdd_val]
  unfold u64Max
  omega

theorem ordinary_preserves_nominal_headroom
    (poll maxAge jitter rawStagger : U64)
    (hAge : maxAge.val ≥ 3) :
    let out := baseCadence poll maxAge jitter ReadPurpose.ordinary rawStagger
    out.maxDelay.val + 2 ≤ maxAge.val := by
  dsimp [baseCadence]
  have hbase_le_half : (u64Min poll (halfAgeCap maxAge)).val ≤ maxAge.val / 2 := by
    rw [u64Min_val, halfAgeCap_val]
    omega
  have hwin_le_headroom : (ordinarySpreadWindow poll maxAge jitter).val ≤
      maxAge.val - (u64Min poll (halfAgeCap maxAge)).val - 2 := by
    unfold ordinarySpreadWindow
    rw [u64Min_val, u64SatSub_val, u64SatSub_val]
    dsimp
    omega
  have hmax : maxAge.val < 2 ^ 64 := maxAge.isLt
  rw [u64SatAdd_val]
  unfold u64Max
  omega

theorem server_floor_always_dominates (input : DurableDeadlineInput) :
    i64ToInt input.serverNotBefore ≤ i64ToInt (clampDurableDeadline input) := by
  rw [i64ToInt_le_iff]
  unfold clampDurableDeadline
  rw [i64MaxVal_val]
  omega

theorem backoff_floor_always_dominates (input : DurableDeadlineInput) :
    i64ToInt input.backoffNextAt ≤ i64ToInt (clampDurableDeadline input) := by
  rw [i64ToInt_le_iff]
  unfold clampDurableDeadline
  dsimp
  split
  · rw [i64MaxVal_val]
    omega
  · rw [i64MaxVal_val, i64MaxVal_val]
    omega

theorem failure_backoff_ignores_schedule
    (input : DurableDeadlineInput)
    (hFail : input.backoffFailures.val > 0) :
    clampDurableDeadline input = i64MaxVal input.backoffNextAt input.serverNotBefore := by
  unfold clampDurableDeadline
  simp [hFail]

theorem healthy_success_bounded_above
    (input : DurableDeadlineInput)
    (atTs : I64)
    (hHealthy : input.backoffFailures.val = 0)
    (hSuccess : input.lastSuccessAt = some atTs)
    (hBackoff : i64ToInt input.backoffNextAt ≤ i64ToInt (i64SatAdd (i64SatAdd atTs (satI64 input.maxCeilingSeconds)) i64One))
    (hServer : i64ToInt input.serverNotBefore ≤ i64ToInt (i64SatAdd (i64SatAdd atTs (satI64 input.maxCeilingSeconds)) i64One)) :
    i64ToInt (clampDurableDeadline input) ≤
      i64ToInt (i64SatAdd (i64SatAdd atTs (satI64 input.maxCeilingSeconds)) i64One) := by
  rw [i64ToInt_le_iff] at hBackoff hServer ⊢
  unfold clampDurableDeadline
  simp only [hHealthy, Nat.lt_irrefl, ↓reduceIte, hSuccess]
  rw [i64MaxVal_val, i64MaxVal_val, i64MinVal_val]
  omega

theorem healthy_in_range_preserves_schedule
    (input : DurableDeadlineInput)
    (hHealthy : input.backoffFailures.val = 0)
    (hBackoff : i64ToInt input.backoffNextAt ≤ i64ToInt input.persistedNextAt)
    (hServer : i64ToInt input.serverNotBefore ≤ i64ToInt input.persistedNextAt)
    (hBound : ∀ atTs, input.lastSuccessAt = some atTs →
      i64ToInt input.persistedNextAt ≤
        i64ToInt (i64SatAdd (i64SatAdd atTs (satI64 input.maxCeilingSeconds)) i64One)) :
    clampDurableDeadline input = input.persistedNextAt := by
  rw [i64ToInt_le_iff] at hBackoff hServer
  apply Fin.ext
  unfold clampDurableDeadline
  simp only [hHealthy, Nat.lt_irrefl, ↓reduceIte]
  cases hs : input.lastSuccessAt with
  | none =>
    dsimp only
    rw [i64MaxVal_val, i64MaxVal_val]
    omega
  | some atTs =>
    have hb := hBound atTs hs
    rw [i64ToInt_le_iff] at hb
    dsimp only
    rw [i64MaxVal_val, i64MaxVal_val, i64MinVal_val]
    omega

private def partBoundNat (baseDelay : U64) : Option U64 → Nat
  | none => u64Max
  | some rem => rem.val - 1 - baseDelay.val

private theorem optionalExtensionCap_val_eligible
    (input : ExtensionCapInput)
    (hel : input.eligible = true) :
    (optionalExtensionCap input).val =
      min (min (min (min input.configuredCap.val maxIdleExtensionSeconds.val)
            (min (input.poll.val + input.jitter.val) u64Max - input.baseDelay.val))
          (min (input.maxAge.val - freshnessMarginSeconds.val - 1 - input.baseDelay.val)
            (input.cycleFloorCap.val - input.baseDelay.val)))
        (partBoundNat input.baseDelay input.participationRemaining) := by
  unfold optionalExtensionCap
  simp only [hel, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [u64Min_val, u64Min_val, u64Min_val, u64Min_val, u64Min_val,
      u64SatSub_val, u64SatAdd_val, u64SatSub_val, u64SatSub_val, u64SatSub_val, u64SatSub_val]
  cases input.participationRemaining with
  | none => rfl
  | some rem => rfl

theorem extension_zero_when_ineligible_or_zero_cap
    (input : ExtensionCapInput)
    (h : input.eligible = false ∨ input.configuredCap.val = 0) :
    (optionalExtensionCap input).val = 0 := by
  cases h with
  | inl hel =>
    unfold optionalExtensionCap
    simp [hel]
  | inr hcap =>
    cases hel : input.eligible with
    | false =>
      unfold optionalExtensionCap
      simp [hel]
    | true =>
      rw [optionalExtensionCap_val_eligible input hel]
      omega

theorem extension_respects_all_caps (input : ExtensionCapInput) :
    let ext := optionalExtensionCap input
    ext.val ≤ min input.configuredCap.val maxIdleExtensionSeconds.val ∧
    (ext.val > 0 →
      input.baseDelay.val + ext.val ≤ input.poll.val + input.jitter.val ∧
      input.baseDelay.val + ext.val + 1 + freshnessMarginSeconds.val ≤ input.maxAge.val ∧
      input.baseDelay.val + ext.val ≤ input.cycleFloorCap.val ∧
      (∀ rem, input.participationRemaining = some rem → input.baseDelay.val + ext.val + 1 ≤ rem.val)) := by
  dsimp
  cases hel : input.eligible with
  | false =>
    have hz : (optionalExtensionCap input).val = 0 :=
      extension_zero_when_ineligible_or_zero_cap input (Or.inl hel)
    omega
  | true =>
    have hv := optionalExtensionCap_val_eligible input hel
    refine ⟨by omega, ?_⟩
    intro hpos
    refine ⟨by omega, by omega, by omega, ?_⟩
    intro rem hrem
    rw [hrem] at hv
    dsimp [partBoundNat] at hv
    omega

theorem extension_bounded_by_policy_ceiling
    (poll maxAge jitter configuredCap cycleFloorCap d m : U64)
    (participationRemaining : Option U64)
    (eligible : Bool)
    (hdm : d.val ≤ m.val) :
    d.val + (optionalExtensionCap {
      poll := poll,
      maxAge := maxAge,
      jitter := jitter,
      configuredCap := configuredCap,
      baseDelay := d,
      cycleFloorCap := cycleFloorCap,
      participationRemaining := participationRemaining,
      eligible := eligible
    }).val ≤
    m.val + (optionalExtensionCap {
      poll := poll,
      maxAge := maxAge,
      jitter := jitter,
      configuredCap := configuredCap,
      baseDelay := m,
      cycleFloorCap := cycleFloorCap,
      participationRemaining := none,
      eligible := true
    }).val := by
  let rhsIn : ExtensionCapInput := {
    poll := poll,
    maxAge := maxAge,
    jitter := jitter,
    configuredCap := configuredCap,
    baseDelay := m,
    cycleFloorCap := cycleFloorCap,
    participationRemaining := none,
    eligible := true
  }
  have hrhs := optionalExtensionCap_val_eligible rhsIn rfl
  cases eligible with
  | false =>
    have hlhs : (optionalExtensionCap {
      poll := poll,
      maxAge := maxAge,
      jitter := jitter,
      configuredCap := configuredCap,
      baseDelay := d,
      cycleFloorCap := cycleFloorCap,
      participationRemaining := participationRemaining,
      eligible := false
    }).val = 0 := by
      unfold optionalExtensionCap
      rfl
    omega
  | true =>
    let lhsIn : ExtensionCapInput := {
      poll := poll,
      maxAge := maxAge,
      jitter := jitter,
      configuredCap := configuredCap,
      baseDelay := d,
      cycleFloorCap := cycleFloorCap,
      participationRemaining := participationRemaining,
      eligible := true
    }
    have hlhs := optionalExtensionCap_val_eligible lhsIn rfl
    have hpart : partBoundNat d participationRemaining ≤ u64Max := by
      cases participationRemaining with
      | none => exact Nat.le_refl _
      | some rem =>
        dsimp [partBoundNat, u64Max]
        have hlt := rem.isLt
        omega
    dsimp [lhsIn, partBoundNat] at hlhs
    dsimp [rhsIn, partBoundNat] at hrhs
    change d.val + (optionalExtensionCap lhsIn).val ≤ m.val + (optionalExtensionCap rhsIn).val
    rw [hlhs, hrhs]
    omega

theorem discovery_failure_base_exact (configured poll maxAge : U64) :
    let out := discoveryFailureBase configured poll maxAge true
    out.val = max configured.val (min poll.val (max 1 (maxAge.val / 2))) ∧
    discoveryFailureBase configured poll maxAge false = configured ∧
    (poll.val = 0 → out = configured) ∧
    (maxAge.val ≤ 1 → out.val = max configured.val (min poll.val 1)) ∧
    (configured.val = u64Max → out = configured) ∧
    (poll.val = u64Max → maxAge.val = u64Max → out.val = max configured.val (u64Max / 2)) := by
  intro out
  have hout : out.val = max configured.val (min poll.val (max 1 (maxAge.val / 2))) := by
    dsimp [out, discoveryFailureBase]
    rw [← halfAgeCap_val, ← u64Min_val]
    split <;> omega
  refine ⟨hout, rfl, ?_, ?_, ?_, ?_⟩
  · intro hpoll
    apply Fin.ext
    omega
  · omega
  · intro hconfigured
    apply Fin.ext
    unfold u64Max at hconfigured
    omega
  · unfold u64Max
    omega

end Agmi.Pacing
