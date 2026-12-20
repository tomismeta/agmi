namespace Agmi.CircuitBreaker

abbrev U64 := Fin (2 ^ 64)
abbrev U8 := Fin 256

inductive State where
  | closed
  | suspect
  | «open»
  | halfOpen
  deriving DecidableEq, Repr

inductive Event where
  | success
  | outage
  | serviceUnavailable
  | neutral
  | cancelled
  deriving DecidableEq, Repr

inductive ObservationKind where
  | transportOutage
  | structured503
  | http2xxValid
  | http2xxUnresolved
  | other
  deriving DecidableEq, Repr

structure Breaker where
  state : State
  strikes : U8
  lastFailure : Option U64
  «until» : U64
  owner : Option U64
  lastAppliedStartSeq : U64
  deriving DecidableEq, Repr

structure ConcurrencyWindow where
  limit : U8
  good : U8
  lastCut : Option U64
  deriving DecidableEq, Repr

structure ScopeEvents where
  originEvent : Option Event
  classEvent : Option Event
  windowEvent : Event
  deriving DecidableEq, Repr

structure ClaimOutcome where
  breaker : Breaker
  won : Bool
  deriving DecidableEq, Repr

structure ScopeClaimOutcome where
  aggregate : Breaker
  origin : Breaker
  «class» : Breaker
  acquiredMask : U8
  won : Bool
  deriving DecidableEq, Repr

def sat8 (n : Nat) : U8 := ⟨min n 255, by omega⟩

def deadline (now : U64) (ms : Nat) : U64 :=
  ⟨min (now.val + ms) (2 ^ 64 - 1), by omega⟩

def recent (now : U64) (failure : Option U64) : Bool :=
  failure.any fun t => decide (t ≤ now ∧ now.val - t.val < 90000)

-- The capped doubling ladder has only four distinct bases.
def baseSeconds (strikes : U8) : Nat :=
  if strikes.val ≤ 2 then 15 else if strikes.val = 3 then 30 else if strikes.val = 4 then 60 else 90

def openDelay (strikes stagger : U8) : Nat :=
  let base := baseSeconds strikes
  (base + min stagger.val (min 5 (90 - base))) * 1000

def openingStrikes (b : Breaker) : U8 :=
  if b.state = .halfOpen then sat8 (min 5 (max 3 (b.strikes.val + 1))) else 2

def opened (b : Breaker) (now seq : U64) (stagger : U8) : Breaker :=
  let strikes := openingStrikes b
  ⟨.open, strikes, some now, deadline now (openDelay strikes stagger), none, seq⟩

def ownerMatches (b : Breaker) (owner : Option U64) : Bool :=
  owner.isSome && decide (b.owner = owner)

def applyEvent (b : Breaker) (event : Event) (now seq : U64) (owner : Option U64)
    (generationMatches openImmediately : Bool) (stagger : U8) : Breaker :=
  if generationMatches = false ∨ seq = 0 ∨ seq ≤ b.lastAppliedStartSeq then b
  else if b.state = .halfOpen ∧ ownerMatches b owner = false then b
  else match event with
    | .success => ⟨.closed, 0, none, 0, none, seq⟩
    | .outage | .serviceUnavailable =>
      match b.state with
      | .open => { b with lastAppliedStartSeq := seq }
      | .halfOpen => opened b now seq stagger
      | .closed | .suspect =>
        if openImmediately = true ∨ (b.state = .suspect ∧ recent now b.lastFailure = true) then
          opened b now seq stagger
        else ⟨.suspect, 1, some now, 0, none, seq⟩
    | .neutral | .cancelled => b

theorem ignored_event_preserves_generation (b : Breaker) (e : Event) (now seq : U64)
    (owner : Option U64) (gen immediate : Bool) (stagger : U8)
    (h : gen = false ∨ seq = 0 ∨ seq ≤ b.lastAppliedStartSeq ∨ e = .neutral ∨ e = .cancelled) :
    applyEvent b e now seq owner gen immediate stagger = b := by
  rcases h with hg | hz | hs | he | he <;> simp_all [applyEvent]

private theorem opening_form (b : Breaker) (e : Event) (now seq : U64)
    (owner : Option U64) (gen immediate : Bool) (stagger : U8) (hb : b.state ≠ .open)
    (h : (applyEvent b e now seq owner gen immediate stagger).state = .open) :
    applyEvent b e now seq owner gen immediate stagger = opened b now seq stagger := by
  unfold applyEvent at h ⊢
  split at h
  · exact absurd h hb
  rename_i hg
  rw [ite_eq_right hg]
  split at h
  · exact absurd h hb
  rename_i ho
  rw [ite_eq_right ho]
  cases e <;> cases hs : b.state <;> simp only [hs] at h ⊢ <;> first
    | rfl
    | contradiction
    | split at h <;> simp_all

theorem open_has_bounded_delay (b : Breaker) (e : Event) (now seq : U64)
    (owner : Option U64) (gen immediate : Bool) (stagger : U8) (hb : b.state ≠ .open)
    (h : (applyEvent b e now seq owner gen immediate stagger).state = .open) :
    let next := applyEvent b e now seq owner gen immediate stagger
    let delay := openDelay next.strikes stagger
    next.owner = none ∧ next.strikes = openingStrikes b ∧
    2 ≤ next.strikes.val ∧ next.strikes.val ≤ 5 ∧
    15000 ≤ delay ∧ delay ≤ 90000 ∧ next.until = deadline now delay ∧
    deadline now 15000 ≤ next.until ∧ next.until ≤ deadline now 90000 := by
  rw [opening_form b e now seq owner gen immediate stagger hb h]
  have bounds : 15 ≤ baseSeconds (openingStrikes b) ∧ baseSeconds (openingStrikes b) ≤ 90 := by
    unfold baseSeconds
    grind
  have strikes : 2 ≤ (openingStrikes b).val ∧ (openingStrikes b).val ≤ 5 := by
    unfold openingStrikes
    split
    · simp only [sat8]; omega
    · decide
  simp only [opened, openDelay, deadline, Fin.le_def, true_and, strikes.1, strikes.2]
  omega

def eligible (b : Breaker) (now : U64) : Bool :=
  decide (b.state = .open ∧ b.owner = none ∧ b.until ≤ now)

def claimProbe (b : Breaker) (now owner : U64) : ClaimOutcome :=
  if eligible b now then ⟨{ b with state := .halfOpen, owner := some owner }, true⟩
  else ⟨b, false⟩

def available (b : Breaker) (now : U64) : Bool :=
  decide (b.state = .closed ∨ b.state = .suspect) || eligible b now

def requiredMask (a o c : Breaker) : U8 :=
  (if a.state = .open then 1 else 0) + (if o.state = .open then 2 else 0) +
    (if c.state = .open then 4 else 0)

def claimScopes (a o c : Breaker) (now owner : U64) : ScopeClaimOutcome :=
  let mask := requiredMask a o c
  if available a now && available o now && available c now && mask != 0 then
    ⟨(claimProbe a now owner).breaker, (claimProbe o now owner).breaker,
      (claimProbe c now owner).breaker, mask, true⟩
  else ⟨a, o, c, 0, false⟩

private theorem claimed_not_open (b : Breaker) (now owner : U64) (h : available b now = true) :
    (claimProbe b now owner).breaker.state ≠ .open := by
  simp only [available, Bool.or_eq_true, decide_eq_true_eq] at h
  unfold claimProbe
  split <;> grind

theorem probe_claim_unique (a o c : Breaker) (now owner later other : U64) :
    (∀ b, let p := claimProbe b now owner
      (p.won = true ↔ b.state = .open ∧ b.owner = none ∧ b.until ≤ now) ∧
      (p.won = true → p.breaker = { b with state := .halfOpen, owner := some owner } ∧
        (claimProbe p.breaker later other).won = false) ∧
      (p.won = false → p.breaker = b)) ∧
    (let s := claimScopes a o c now owner
     if available a now = true ∧ available o now = true ∧ available c now = true ∧
         (a.state = .open ∨ o.state = .open ∨ c.state = .open) then
       s = ⟨(claimProbe a now owner).breaker, (claimProbe o now owner).breaker,
         (claimProbe c now owner).breaker, requiredMask a o c, true⟩ ∧
       s.acquiredMask ≠ 0 ∧ (claimScopes s.aggregate s.origin s.class later other).won = false
     else s = ⟨a, o, c, 0, false⟩) := by
  constructor
  · intro b
    by_cases h : b.state = .open ∧ b.owner = none ∧ b.until ≤ now <;> simp [claimProbe, eligible, h]
  · have mask : requiredMask a o c ≠ 0 ↔ a.state = .open ∨ o.state = .open ∨ c.state = .open := by
      unfold requiredMask
      split <;> split <;> split <;> simp_all <;> decide
    simp only [claimScopes, Bool.and_eq_true, bne_iff_ne, mask, and_assoc]
    split
    next h =>
      refine ⟨rfl, mask.mpr h.2.2.2, ?_⟩
      simp [claimed_not_open a now owner h.1, claimed_not_open o now owner h.2.1,
        claimed_not_open c now owner h.2.2.1, requiredMask]
    · rfl

def releaseProbe (b : Breaker) (owner : U64) (gen sent : Bool) (now : U64) : Breaker :=
  if gen = true ∧ b.state = .halfOpen ∧ b.owner = some owner then
    { b with state := .open, owner := none, «until» := if sent then deadline now 15000 else b.until }
  else b

theorem release_owner_only (b : Breaker) (owner now seq : U64) (gen sent : Bool)
    (e : Event) (provided : Option U64) (immediate : Bool) (stagger : U8) :
    (let released := releaseProbe b owner gen sent now
     if gen = true ∧ b.state = .halfOpen ∧ b.owner = some owner then
       released.state = .open ∧ released.owner = none ∧
       released.until = (if sent then deadline now 15000 else b.until)
     else released = b) ∧
    (b.state = .halfOpen → (gen = false ∨ provided = none ∨ b.owner ≠ provided) →
      applyEvent b e now seq provided gen immediate stagger = b) := by
  constructor
  · unfold releaseProbe; split <;> simp_all
  · intro hs h
    rcases h with hg | hp | hp
    · simp [applyEvent, hg]
    · simp [applyEvent, hs, hp, ownerMatches]
    · simp [applyEvent, hs, hp, ownerMatches]

def routeObservationScope (kind : ObservationKind) (restricted : Bool) : ScopeEvents :=
  if restricted then ⟨none, none, .neutral⟩
  else match kind with
    | .transportOutage => ⟨some .outage, none, .outage⟩
    | .structured503 => ⟨some .success, some .serviceUnavailable, .neutral⟩
    | .http2xxValid => ⟨some .success, some .success, .success⟩
    | .http2xxUnresolved => ⟨some .success, none, .success⟩
    | .other => ⟨none, none, .neutral⟩

def updateWindow (w : ConcurrencyWindow) (now : U64) (e : Event) (aggregateOpen : Bool) :
    ConcurrencyWindow :=
  match e with
  | .outage =>
    if w.lastCut.any (fun t => decide (now.val - t.val < 15000)) then { w with good := 0 }
    else ⟨sat8 (max (w.limit.val / 2) 1), 0, some now⟩
  | .success =>
    if aggregateOpen then w
    else if w.limit.val ≥ 6 then ⟨6, 0, w.lastCut⟩
    else if (sat8 (w.good.val + 1)).val ≥ w.limit.val then
      ⟨sat8 (min (w.limit.val + 1) 6), 0, w.lastCut⟩
    else { w with good := sat8 (w.good.val + 1) }
  | .serviceUnavailable | .neutral | .cancelled => w

theorem class_loss_is_local (w : ConcurrencyWindow) (now : U64) (aggregateOpen : Bool)
    (kind : ObservationKind) :
    let routed := routeObservationScope .structured503 false
    routed = ⟨some .success, some .serviceUnavailable, .neutral⟩ ∧
    updateWindow w now routed.windowEvent aggregateOpen = w ∧
    routeObservationScope kind true = ⟨none, none, .neutral⟩ ∧
    ∀ (b : Breaker) (owner seq : U64) (immediate : Bool) (stagger : U8),
      b.state = .halfOpen → b.owner = some owner → seq > b.lastAppliedStartSeq →
      applyEvent b .success now seq (some owner) true immediate stagger =
        ⟨.closed, 0, none, 0, none, seq⟩ := by
  refine ⟨rfl, rfl, rfl, ?_⟩
  intro b owner seq immediate stagger hs ho hseq
  have hn : seq ≠ 0 := by
    intro hz
    exact (Fin.not_le.mpr hseq) (hz ▸ Fin.zero_le _)
  simp [applyEvent, ownerMatches, hs, ho, hn, Fin.not_le.mpr hseq]

def Valid (w : ConcurrencyWindow) : Prop :=
  1 ≤ w.limit.val ∧ w.limit.val ≤ 6 ∧ w.good.val < w.limit.val

theorem limit_bounds (w : ConcurrencyWindow) (now : U64) (e : Event) (aggregateOpen : Bool)
    (hw : Valid w) :
    Valid (updateWindow w now e aggregateOpen) ∧
    (∀ t, w.lastCut = some t → now.val - t.val < 15000 →
      updateWindow w now .outage aggregateOpen = { w with good := 0 }) ∧
    updateWindow w now .success true = w ∧ updateWindow w now .neutral aggregateOpen = w := by
  refine ⟨?_, ?_, rfl, rfl⟩
  · cases e <;> simp only [updateWindow, sat8] <;> try exact hw
    · split
      · exact hw
      split
      · simp [Valid]; decide
      unfold Valid at hw
      by_cases h : min (w.good.val + 1) 255 ≥ w.limit.val <;>
        simp only [h, ↓reduceIte, Valid, Fin.val_zero] <;> omega
    · unfold Valid at hw
      split <;> simp only [Valid, Fin.val_zero] <;> omega
  · intro t ht h
    simp [updateWindow, ht, h]

def filteredAttemptBudget (n maximum active : U8) (isProbe : Bool) : U8 :=
  if isProbe then 1
  else if active.val = 0 then 0
  else sat8 (min (active.val + (maximum.val - n.val)) 5)

def ValidBudget (n maximum : U8) : Prop :=
  1 ≤ n.val ∧ n.val ≤ 4 ∧ n.val ≤ maximum.val ∧ maximum.val ≤ n.val + 1

theorem filtered_budget_valid (n maximum active : U8) (h : ValidBudget n maximum)
    (ha : 1 ≤ active.val) (hn : active.val ≤ n.val) :
    let budget := filteredAttemptBudget n maximum active false
    ValidBudget active budget ∧ budget.val ≤ 5 ∧
    budget.val - active.val = maximum.val - n.val ∧
    filteredAttemptBudget n maximum 1 true = 1 := by
  unfold ValidBudget at h
  have hz : active.val ≠ 0 := by omega
  simp [ValidBudget, filteredAttemptBudget, hz, sat8]
  omega

def keepCandidate (isEffect isFirst : Bool) (now : U64) (first candidate : Option U64) : Bool :=
  isEffect || isFirst || !(recent now first && recent now candidate)

-- The route uses the post-filter count; only reads can take a probe lease.
def routeEntitlement (effect probeRequested : Bool) (n maximum : U8) (now : U64)
    (first : Option U64) (alternates : List (Option U64)) : U8 × Bool :=
  let kept := alternates.filter (keepCandidate effect false now first)
  let probe := !effect && probeRequested
  (filteredAttemptBudget n maximum (sat8 (kept.length + 1)) probe, probe)

theorem effects_unfiltered (n maximum : U8) (h : ValidBudget n maximum) (probeRequested : Bool)
    (now : U64) (first : Option U64) (alternates : List (Option U64))
    (hc : alternates.length + 1 = n.val) :
    (∀ isFirst candidate, keepCandidate true isFirst now first candidate = true) ∧
    routeEntitlement true probeRequested n maximum now first alternates = (maximum, false) := by
  constructor
  · intros; rfl
  · have kept : alternates.filter (keepCandidate true false now first) = alternates :=
      List.filter_eq_self.mpr (by intros; rfl)
    have count : sat8 n.val = n := Fin.ext (Nat.min_eq_left (by omega))
    simp only [routeEntitlement, kept, hc, count]
    refine Prod.ext (Fin.ext ?_) rfl
    change (filteredAttemptBudget n maximum n false).val = maximum.val
    have budget := filtered_budget_valid n maximum n h h.1 (Nat.le_refl _)
    unfold ValidBudget at h budget
    omega

theorem pairwise_filter_requires_overlap (effect isFirst : Bool) (now : U64)
    (first candidate : Option U64) :
    keepCandidate effect isFirst now first candidate = false ↔
      effect = false ∧ isFirst = false ∧
      (∃ t, first = some t ∧ t ≤ now ∧ now.val - t.val < 90000) ∧
      (∃ t, candidate = some t ∧ t ≤ now ∧ now.val - t.val < 90000) := by
  cases first <;> cases candidate <;> simp [keepCandidate, recent, and_assoc]

end Agmi.CircuitBreaker
