/-
  Kernel 7: Pure bounded origin-fallback routing, attempt budget conservation,
  retry-admission fencing, and single-flight primary failback probe state machine.
-/
namespace Agmi.OriginRouting

def maxOrigins : Nat := 4
def maxAttemptsCap : Nat := 5
def u64Max : Nat := 18446744073709551615

def satAddU64 (a b : Nat) : Nat :=
  min u64Max (a + b)

inductive RequestKind where
  | readGet
  | readNonGet
  | effect
  deriving DecidableEq, Repr

inductive AttemptOutcome where
  | preConnectFailure
  | readConnectOrHeaderTimeout
  | stalePooledSocket
  | edgeOutageHttp
  | restrictionOrTerminalHttp
  | postSendOrBodyFailure
  | success
  deriving DecidableEq, Repr

inductive Disposition where
  | complete
  | retryStaleSocket
  | advanceOrigin
  | stop
  deriving DecidableEq, Repr

structure AttemptBudget where
  originCount : Nat
  maxAttempts : Nat
  visitedOrigins : Nat
  attemptsUsed : Nat
  staleRetryUsed : Bool
  deriving DecidableEq, Repr

structure StepGuard where
  fenceAllowsSecondary : Bool
  deadlineRemaining : Bool
  effectCutoffValid : Bool
  deriving DecidableEq, Repr

structure StickyState where
  originCount : Nat
  preferred : Nat
  stickyActive : Bool
  stickyExpired : Bool
  probeInFlight : Bool
  generation : Nat
  deriving DecidableEq, Repr

structure BeginRoute where
  state : StickyState
  startOrigin : Nat
  claimedProbe : Bool
  deriving DecidableEq, Repr

def validBudgetBounds (originCount maxAttempts : Nat) : Bool :=
  originCount ≥ 1 && originCount ≤ maxOrigins &&
  maxAttempts ≥ originCount && maxAttempts ≤ min (originCount + 1) maxAttemptsCap

def unvisitedDistinct (b : AttemptBudget) : Nat :=
  b.originCount - b.visitedOrigins

def canTakeNextOrigin (b : AttemptBudget) : Bool :=
  b.visitedOrigins < b.originCount && b.attemptsUsed < b.maxAttempts

def takeNextOrigin (b : AttemptBudget) : Option AttemptBudget :=
  if canTakeNextOrigin b then
    some { b with visitedOrigins := b.visitedOrigins + 1, attemptsUsed := b.attemptsUsed + 1 }
  else
    none

def canClaimStaleSocketRetry (b : AttemptBudget) : Bool :=
  !b.staleRetryUsed &&
  b.attemptsUsed < b.maxAttempts &&
  (b.maxAttempts - b.attemptsUsed) > unvisitedDistinct b

def claimStaleSocketRetry (b : AttemptBudget) : Option AttemptBudget :=
  if canClaimStaleSocketRetry b then
    some { b with attemptsUsed := b.attemptsUsed + 1, staleRetryUsed := true }
  else
    none

def decideStep
    (kind : RequestKind)
    (outcome : AttemptOutcome)
    (guard : StepGuard)
    (budget : AttemptBudget) : Disposition :=
  match outcome with
  | .success => .complete
  | .restrictionOrTerminalHttp | .postSendOrBodyFailure => .stop
  | .preConnectFailure =>
    match kind with
    | .effect =>
      if guard.fenceAllowsSecondary && guard.deadlineRemaining && guard.effectCutoffValid && canTakeNextOrigin budget then
        .advanceOrigin
      else
        .stop
    | .readGet | .readNonGet =>
      if guard.fenceAllowsSecondary && guard.deadlineRemaining && canTakeNextOrigin budget then
        .advanceOrigin
      else
        .stop
  | .readConnectOrHeaderTimeout =>
    match kind with
    | .effect => .stop
    | .readGet | .readNonGet =>
      if guard.fenceAllowsSecondary && guard.deadlineRemaining && canTakeNextOrigin budget then
        .advanceOrigin
      else
        .stop
  | .stalePooledSocket =>
    match kind with
    | .readGet =>
      if guard.fenceAllowsSecondary && guard.deadlineRemaining && canClaimStaleSocketRetry budget then
        .retryStaleSocket
      else
        .stop
    | .readNonGet | .effect => .stop
  | .edgeOutageHttp =>
    match kind with
    | .readGet =>
      if guard.fenceAllowsSecondary && guard.deadlineRemaining && canTakeNextOrigin budget then
        .advanceOrigin
      else
        .stop
    | .readNonGet | .effect => .stop

def fenceCapture (currentGen pendingRestrictions : Nat) : Nat × Bool :=
  (currentGen, pendingRestrictions == 0 && decide (currentGen < u64Max))

def fenceAllows
    (tokenGen : Nat) (tokenEligible : Bool) (currentGen pendingRestrictions : Nat) : Bool :=
  tokenEligible &&
    pendingRestrictions == 0 &&
    decide (currentGen < u64Max) &&
    tokenGen == currentGen

def fenceNoteRestriction (currentGen pendingRestrictions : Nat) : Nat × Nat :=
  (satAddU64 currentGen 1, satAddU64 pendingRestrictions 1)

def fenceRevokeAuthority (currentGen pendingRestrictions : Nat) : Nat × Nat :=
  (satAddU64 currentGen 1, pendingRestrictions)

def fenceAckDrain (currentGen pendingRestrictions : Nat) : Nat × Nat :=
  (currentGen, pendingRestrictions - 1)

def beginRoute (s : StickyState) (allowProbe : Bool) : BeginRoute :=
  if s.originCount ≤ 1 then
    { state := s, startOrigin := 0, claimedProbe := false }
  else
    let last := s.originCount - 1
    let pref := if s.preferred < last then s.preferred else last
    if pref != 0 && s.stickyExpired && allowProbe && !s.probeInFlight && decide (s.generation < u64Max) then
      { state := { s with probeInFlight := true }, startOrigin := 0, claimedProbe := true }
    else if pref != 0 && !s.stickyActive && !s.stickyExpired then
      { state := s, startOrigin := 0, claimedProbe := false }
    else
      { state := s, startOrigin := pref, claimedProbe := false }

def releaseCancelledProbe (s : StickyState) (startGen : Nat) : StickyState :=
  if startGen == s.generation then { s with probeInFlight := false } else s

def completeRoute
    (s : StickyState)
    (startGen : Nat)
    (wasProbe : Bool)
    (chosenOrigin : Nat)
    (failedOver : Bool)
    (stickyEnabled : Bool) : StickyState :=
  if s.originCount ≤ 1 || chosenOrigin ≥ s.originCount || startGen < s.generation || s.generation ≥ u64Max then
    s
  else if wasProbe && chosenOrigin == 0 then
    { s with
      preferred := 0,
      stickyActive := false,
      stickyExpired := false,
      probeInFlight := false,
      generation := satAddU64 s.generation 1 }
  else if wasProbe && chosenOrigin != 0 && failedOver then
    let nextPref := if stickyEnabled then chosenOrigin else 0
    { s with
      preferred := nextPref,
      stickyActive := stickyEnabled,
      stickyExpired := false,
      probeInFlight := false,
      generation := satAddU64 s.generation 1 }
  else if failedOver && (if stickyEnabled then chosenOrigin else 0) != s.preferred then
    let nextPref := if stickyEnabled then chosenOrigin else 0
    { s with
      preferred := nextPref,
      stickyActive := stickyEnabled && nextPref != 0,
      stickyExpired := false,
      probeInFlight := false,
      generation := satAddU64 s.generation 1 }
  else if wasProbe && startGen == s.generation then
    { s with probeInFlight := false }
  else
    s

/-! ### Safety & Conservation Theorems (16) -/

theorem effect_never_advances_on_http_or_post_send
    (o : AttemptOutcome) (g : StepGuard) (b : AttemptBudget)
    (h : o = .readConnectOrHeaderTimeout ∨ o = .stalePooledSocket ∨ o = .edgeOutageHttp ∨
         o = .restrictionOrTerminalHttp ∨ o = .postSendOrBodyFailure) :
    decideStep .effect o g b = .stop := by
  rcases h with rfl | rfl | rfl | rfl | rfl <;> rfl

theorem effect_never_stale_retries
    (o : AttemptOutcome) (g : StepGuard) (b : AttemptBudget) :
    decideStep .effect o g b ≠ .retryStaleSocket := by
  cases o <;> simp [decideStep] <;> split <;> simp

theorem effect_advance_requires_preconnect_and_all_guards
    (o : AttemptOutcome) (g : StepGuard) (b : AttemptBudget)
    (h : decideStep .effect o g b = .advanceOrigin) :
    o = .preConnectFailure ∧ g.fenceAllowsSecondary = true ∧
      g.deadlineRemaining = true ∧ g.effectCutoffValid = true ∧ canTakeNextOrigin b = true := by
  cases o with
  | preConnectFailure =>
    simp [decideStep] at h
    exact ⟨rfl, h.1, h.2.1, h.2.2.1, h.2.2.2⟩
  | _ =>
    simp [decideStep] at h

theorem restriction_and_post_send_always_stop
    (k : RequestKind) (o : AttemptOutcome) (g : StepGuard) (b : AttemptBudget)
    (h : o = .restrictionOrTerminalHttp ∨ o = .postSendOrBodyFailure) :
    decideStep k o g b = .stop := by
  rcases h with rfl | rfl <;> rfl

theorem stale_retry_preserves_distinct_origin_budget
    (b b' : AttemptBudget)
    (h : claimStaleSocketRetry b = some b') :
    b'.maxAttempts - b'.attemptsUsed ≥ unvisitedDistinct b' ∧ b'.staleRetryUsed = true := by
  unfold claimStaleSocketRetry at h
  split at h
  · rename_i hc
    injection h with heq
    subst heq
    simp [canClaimStaleSocketRetry, unvisitedDistinct] at hc ⊢
    omega
  · cases h

theorem attempt_budget_never_exceeds_cap
    (b b' : AttemptBudget)
    (hvalid : validBudgetBounds b.originCount b.maxAttempts = true)
    (hvis : b.visitedOrigins ≤ b.originCount)
    (hstep : takeNextOrigin b = some b' ∨ claimStaleSocketRetry b = some b') :
    b'.visitedOrigins ≤ b'.originCount ∧
      b'.attemptsUsed ≤ b'.maxAttempts ∧
      b'.maxAttempts ≤ maxAttemptsCap := by
  simp [validBudgetBounds, maxOrigins, maxAttemptsCap] at hvalid
  have hcap : b.maxAttempts ≤ 5 := Nat.le_trans (of_decide_eq_true hvalid.2) (Nat.min_le_right _ _)
  rcases hstep with hnext | hstale
  · unfold takeNextOrigin at hnext
    split at hnext
    · rename_i hc
      injection hnext with heq
      subst heq
      simp [canTakeNextOrigin, maxAttemptsCap] at hc ⊢
      omega
    · cases hnext
  · unfold claimStaleSocketRetry at hstale
    split at hstale
    · rename_i hc
      injection hstale with heq
      subst heq
      simp [canClaimStaleSocketRetry, maxAttemptsCap] at hc ⊢
      omega
    · cases hstale

theorem fence_note_vetoes_prior_token
    (tokenGen : Nat) (tokenEligible : Bool) (currentGen pending : Nat)
    (hle : tokenGen ≤ currentGen) :
    let noted := fenceNoteRestriction currentGen pending
    let drained := fenceAckDrain noted.1 noted.2
    fenceAllows tokenGen tokenEligible noted.1 noted.2 = false ∧
      fenceAllows tokenGen tokenEligible drained.1 drained.2 = false := by
  by_cases hsat : currentGen + 1 < u64Max
  · have hmin : satAddU64 currentGen 1 = currentGen + 1 := by
      unfold satAddU64; omega
    simp [fenceNoteRestriction, fenceAckDrain, fenceAllows, hmin]
    constructor <;> intro _ _ _ <;> omega
  · have hmin : satAddU64 currentGen 1 = u64Max := by
      unfold satAddU64; omega
    simp [fenceNoteRestriction, fenceAckDrain, fenceAllows, hmin]

theorem fence_pending_blocks_all_secondary
    (tokenGen : Nat) (tokenEligible : Bool) (currentGen pending : Nat)
    (hp : pending > 0) :
    fenceAllows tokenGen tokenEligible currentGen pending = false := by
  simp [fenceAllows]
  omega

theorem fence_capture_while_pending_never_allows
    (currentGen pending futureGen futurePending : Nat)
    (hp : pending > 0) :
    let tok := fenceCapture currentGen pending
    fenceAllows tok.1 tok.2 futureGen futurePending = false := by
  have hne : (pending == 0) = false := by
    cases pending with
    | zero => omega
    | succ _ => rfl
  simp [fenceCapture, fenceAllows, hne]

theorem fence_revoke_invalidates_prior_token
    (tokenGen : Nat) (tokenEligible : Bool) (currentGen pending : Nat)
    (hle : tokenGen ≤ currentGen) :
    let rev := fenceRevokeAuthority currentGen pending
    fenceAllows tokenGen tokenEligible rev.1 rev.2 = false := by
  by_cases hsat : currentGen + 1 < u64Max
  · have hmin : satAddU64 currentGen 1 = currentGen + 1 := by
      unfold satAddU64; omega
    simp [fenceRevokeAuthority, fenceAllows, hmin]
    intro _ _ _
    omega
  · have hmin : satAddU64 currentGen 1 = u64Max := by
      unfold satAddU64; omega
    simp [fenceRevokeAuthority, fenceAllows, hmin]

theorem effect_never_claims_primary_probe (s : StickyState) :
    (beginRoute s false).claimedProbe = false := by
  unfold beginRoute
  by_cases h1 : s.originCount ≤ 1
  · simp [h1]
  · simp only [h1, ↓reduceIte, Bool.and_false, Bool.false_and, Bool.false_eq_true]
    split <;> split <;> rfl

theorem single_flight_probe_exclusive (s : StickyState)
    (h : s.probeInFlight = true) :
    (beginRoute s true).claimedProbe = false := by
  unfold beginRoute
  by_cases h1 : s.originCount ≤ 1
  · simp [h1]
  · simp only [h1, h, ↓reduceIte, Bool.not_true, Bool.and_false, Bool.false_and, Bool.false_eq_true]
    split <;> split <;> rfl

theorem cancelled_probe_releases_exclusivity (s : StickyState) :
    (releaseCancelledProbe (beginRoute s true).state s.generation).probeInFlight = false := by
  have hgen : (beginRoute s true).state.generation = s.generation := by
    unfold beginRoute
    split
    · rfl
    · dsimp only
      split <;> split <;> (try rfl) <;> split <;> rfl
  simp [releaseCancelledProbe, hgen]

theorem ordinary_mirror_success_preserves_state
    (s : StickyState) (chosen : Nat) (stickyEnabled : Bool) :
    completeRoute s s.generation false chosen false stickyEnabled = s := by
  unfold completeRoute
  split <;> simp

theorem stale_generation_ignored
    (s : StickyState) (startGen : Nat) (wasProbe : Bool) (chosen : Nat)
    (failedOver stickyEnabled : Bool)
    (hstale : startGen < s.generation) :
    completeRoute s startGen wasProbe chosen failedOver stickyEnabled = s := by
  unfold completeRoute
  have hcond : (s.originCount ≤ 1 || decide (chosen ≥ s.originCount) || decide (startGen < s.generation) || decide (s.generation ≥ u64Max)) = true := by
    simp [hstale]
  simp [hcond]

theorem probe_success_restores_primary
    (s : StickyState) (stickyEnabled : Bool)
    (hmulti : s.originCount > 1)
    (hgen : s.generation < u64Max) :
    let res := completeRoute s s.generation true 0 false stickyEnabled
    res.preferred = 0 ∧ res.probeInFlight = false ∧ res.generation = s.generation + 1 := by
  unfold completeRoute
  have h1 : ¬ (s.originCount ≤ 1) := by omega
  have h2 : ¬ (0 ≥ s.originCount) := by omega
  have h3 : ¬ (s.generation < s.generation) := by omega
  have h4 : ¬ (s.generation ≥ u64Max) := by omega
  simp [h1, h2, h3, h4, satAddU64]
  omega

end Agmi.OriginRouting
