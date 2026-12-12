namespace Agmi.Outcome

abbrev U64 := Fin (2 ^ 64)

def u64Bound : Nat := 2 ^ 64

def u64Max : Nat := 2 ^ 64 - 1

def u64SaturatingAdd (a b : U64) : U64 :=
  let s := a.val + b.val
  if h : s < u64Bound then
    ⟨s, h⟩
  else
    ⟨u64Max, by decide⟩

inductive Lane where
  | answer
  | judge
  | mine
  deriving DecidableEq, Repr

inductive Source where
  | submit
  | bound
  | receipt
  | registration
  deriving DecidableEq, Repr

inductive Http where
  | h200
  | h202
  | h400
  | h403
  | h408
  | h409
  | h429
  | h503
  | other
  deriving DecidableEq, Repr

inductive Decode where
  | object
  | bad
  | expiryOpposition
  deriving DecidableEq, Repr

inductive Flag where
  | absent
  | no
  | yes
  | invalid
  deriving DecidableEq, Repr

inductive Binding where
  | absent
  | newSafe
  | exact
  | mismatch
  | invalid
  deriving DecidableEq, Repr

inductive Tx where
  | none
  | answer
  | judge
  | exactReceipt
  | other
  deriving DecidableEq, Repr

inductive State where
  | absent
  | queued
  | running
  | processing
  | done
  | expired
  | other
  deriving DecidableEq, Repr

inductive Status where
  | absent
  | pending
  | processing
  | included
  | rejected
  | expired
  | refused
  | other
  deriving DecidableEq, Repr

inductive Code where
  | none
  | duplicateFlight
  | closing
  | exactHalt
  | expired
  | answerDuplicate
  | judgeDenied
  | staleSeed
  | length
  | sealedGrade
  | other
  | conflict
  deriving DecidableEq, Repr

structure Facts where
  lane : Lane
  source : Source
  http : Http
  decode : Decode
  job : Binding
  tx : Tx
  state : State
  status : Status
  code : Code
  ok : Flag
  success : Flag
  accepted : Flag
  queued : Flag
  processed : Flag
  halted : Flag
  nonce : Option U64
  attested : Option U64
  nonceBad : Bool
  attestedBad : Bool
  nestedOpposition : Bool
  hasError : Bool
  expiryFlat : Bool
  boundCurrent : Bool
  disputed : Bool
  addressMatches : Bool
  credentialFields : Bool
  validCredentials : Bool
  proofFields : Bool
  badDelay : Bool
  checkpoint : Flag
  window : Flag
  header : Option U64
  body : Option U64
  deriving DecidableEq, Repr

inductive Decision where
  | unknown
  | conflict
  | mismatch
  | pendingBound
  | queue
  | include
  | reject
  | processed
  | processedUncertain
  | retry (after : U64)
  | expire
  | mined
  | receiptOpen
  | receiptFinal
  | receiptRejected
  | registered
  | registrationRejected (delay : U64)
  deriving DecidableEq, Repr

inductive Scope where
  | none
  | account
  | resource
  | answerJudgeEffects
  deriving DecidableEq, Repr

structure ResultFacts where
  decision : Decision
  scope : Scope
  minimum : Option U64
  usable : Bool
  deriving DecidableEq, Repr

def minimum (a b : Option U64) : Option U64 :=
  match a, b with
  | some x, some y => some (if x.val ≥ y.val then x else y)
  | some x, none => some x
  | none, some y => some y
  | none, none => none

def registrationFloor (received delay : U64) : U64 :=
  let base := u64SaturatingAdd received delay
  if delay.val != 0 then
    u64SaturatingAdd base ⟨1, by decide⟩
  else
    base

def anyFlagInvalid (f : Facts) : Bool :=
  f.ok == Flag.invalid
    || f.success == Flag.invalid
    || f.accepted == Flag.invalid
    || f.queued == Flag.invalid
    || f.processed == Flag.invalid
    || f.halted == Flag.invalid
    || f.checkpoint == Flag.invalid
    || f.window == Flag.invalid

def isPendingState (s : State) : Bool :=
  match s with
  | State.queued | State.running | State.processing => true
  | _ => false

def isAbsentOrPendingState (s : State) : Bool :=
  match s with
  | State.absent | State.queued | State.running | State.processing => true
  | _ => false

def isAbsentOrPendingStatus (s : Status) : Bool :=
  match s with
  | Status.absent | Status.pending | Status.processing => true
  | _ => false

def isAbsentOrYes (fl : Flag) : Bool :=
  match fl with
  | Flag.absent | Flag.yes => true
  | _ => false

def isAbsentOrNo (fl : Flag) : Bool :=
  match fl with
  | Flag.absent | Flag.no => true
  | _ => false

def isWalletSource (s : Source) : Bool :=
  match s with
  | Source.submit | Source.bound => true
  | _ => false

def isRejectedCompatibleStatus (s : Status) : Bool :=
  match s with
  | Status.absent | Status.rejected | Status.refused => true
  | _ => false

def isAcceptedOrProcessingStatus (s : Status) : Bool :=
  match s with
  | Status.included | Status.pending | Status.processing => true
  | _ => false

def pendingCommon (f : Facts) : Bool :=
  f.decode == Decode.object
    && isWalletSource f.source
    && isAbsentOrPendingState f.state
    && isAbsentOrPendingStatus f.status
    && f.tx == Tx.none
    && !f.nestedOpposition
    && !anyFlagInvalid f
    && !f.nonceBad
    && !f.attestedBad
    && f.nonce.isNone
    && f.attested.isNone
    && isAbsentOrYes f.ok
    && isAbsentOrYes f.success
    && isAbsentOrYes f.accepted
    && isAbsentOrYes f.queued
    && isAbsentOrNo f.processed
    && isAbsentOrNo f.halted
    && isAbsentOrNo f.checkpoint
    && isAbsentOrNo f.window

def pendingJobCompatible (f : Facts) : Bool :=
  match f.source with
  | Source.submit => f.job == Binding.newSafe
  | Source.bound =>
    f.boundCurrent
      && (f.job == Binding.exact
        || (f.job == Binding.absent
          && f.http == Http.h202
          && f.code == Code.none
          && !f.hasError
          && isPendingState f.state))
  | Source.receipt | Source.registration => false

def pending (f : Facts) : Bool :=
  if !pendingCommon f || !pendingJobCompatible f then
    false
  else
    match f.http with
    | Http.h202 => (f.code == Code.none && !f.hasError) || f.code == Code.duplicateFlight
    | Http.h409 | Http.h429 => f.code == Code.duplicateFlight && f.job != Binding.absent
    | _ => false

def expiryOpposes (f : Facts) : Bool :=
  f.nestedOpposition
    || f.job != Binding.absent
    || f.tx != Tx.none
    || !(f.state == State.absent || f.state == State.expired)
    || !(f.status == Status.absent || f.status == Status.expired)
    || f.code == Code.duplicateFlight
    || f.code == Code.conflict
    || anyFlagInvalid f
    || !isAbsentOrNo f.ok
    || !isAbsentOrNo f.success
    || !isAbsentOrNo f.accepted
    || !isAbsentOrNo f.queued
    || !isAbsentOrNo f.processed
    || !isAbsentOrNo f.checkpoint
    || !isAbsentOrNo f.window
    || f.halted == Flag.yes
    || f.nonce.isSome
    || f.nonceBad
    || f.attested.isSome
    || f.attestedBad

def cleanRefusalBody (f : Facts) : Bool :=
  f.job == Binding.absent
    && f.tx == Tx.none
    && f.state == State.absent
    && (f.status == Status.absent || f.status == Status.refused)
    && isAbsentOrNo f.ok
    && isAbsentOrNo f.success
    && isAbsentOrNo f.accepted
    && isAbsentOrNo f.queued
    && isAbsentOrNo f.processed
    && isAbsentOrNo f.checkpoint
    && isAbsentOrNo f.window
    && !anyFlagInvalid f
    && !f.nestedOpposition
    && f.nonce.isNone
    && !f.nonceBad
    && f.attested.isNone
    && !f.attestedBad
    && f.code != Code.conflict
    && f.code != Code.duplicateFlight

def positiveNonce (n : Option U64) : Bool :=
  match n with
  | some v => v.val > 0
  | none => false

def receiptConflict (f : Facts) : Bool :=
  f.nestedOpposition
    || f.code != Code.none
    || f.hasError
    || f.nonceBad
    || anyFlagInvalid f
    || f.ok == Flag.no
    || f.success == Flag.no
    || f.accepted == Flag.no
    || f.processed == Flag.no
    || f.queued == Flag.yes
    || f.halted == Flag.yes
    || !(f.state == State.absent || f.state == State.done)

def decideReceipt (f : Facts) : Decision × Bool :=
  if f.decode == Decode.expiryOpposition then
    (Decision.conflict, false)
  else if f.decode != Decode.object then
    (Decision.unknown, false)
  else if !f.boundCurrent
      || !f.addressMatches
      || f.job == Binding.mismatch
      || f.job == Binding.invalid
      || f.tx == Tx.other
      || f.tx == Tx.answer
      || f.tx == Tx.judge then
    (Decision.mismatch, false)
  else if f.http != Http.h200 then
    if f.nestedOpposition || f.code == Code.conflict || anyFlagInvalid f then
      (Decision.conflict, false)
    else
      (Decision.unknown, false)
  else if f.tx != Tx.exactReceipt then
    (Decision.mismatch, false)
  else if receiptConflict f then
    (Decision.conflict, false)
  else if !positiveNonce f.nonce then
    (Decision.unknown, false)
  else
    match f.status with
    | Status.rejected =>
      if f.checkpoint == Flag.yes || f.window == Flag.yes then
        (Decision.conflict, false)
      else
        (Decision.receiptRejected, true)
    | Status.included =>
      if f.checkpoint == Flag.yes then
        (Decision.receiptFinal, true)
      else if f.window == Flag.yes then
        (Decision.receiptOpen, true)
      else
        (Decision.unknown, false)
    | _ => (Decision.unknown, false)

def registrationConflict (f : Facts) : Bool :=
  !isAbsentOrNo f.ok
    || !isAbsentOrNo f.success
    || !isAbsentOrNo f.accepted
    || !isAbsentOrNo f.queued
    || !isAbsentOrNo f.processed
    || !isAbsentOrNo f.checkpoint
    || !isAbsentOrNo f.window
    || f.halted == Flag.yes
    || f.state != State.absent
    || !isRejectedCompatibleStatus f.status
    || f.code == Code.duplicateFlight
    || f.tx != Tx.none
    || f.job != Binding.absent
    || f.nonce.isSome
    || f.nonceBad
    || f.attested.isSome
    || f.attestedBad

def decideRegistration (f : Facts) (min : Option U64) : Decision × Bool :=
  if f.decode == Decode.expiryOpposition then
    (Decision.conflict, false)
  else if f.decode != Decode.object then
    (Decision.unknown, false)
  else if f.nestedOpposition || f.code == Code.conflict || anyFlagInvalid f then
    (Decision.conflict, false)
  else if f.http == Http.h200 && f.ok == Flag.yes then
    if !f.validCredentials then
      (Decision.unknown, false)
    else if f.hasError
        || f.code != Code.none
        || f.success == Flag.no
        || f.halted == Flag.yes then
      (Decision.conflict, false)
    else
      (Decision.registered, true)
  else if f.credentialFields then
    (Decision.conflict, false)
  else if registrationConflict f then
    (Decision.conflict, false)
  else if f.badDelay then
    (Decision.unknown, false)
  else if (f.http == Http.h403 && f.proofFields) || (f.http == Http.h429 && f.body.isSome) then
    (Decision.registrationRejected (min.getD ⟨0, by decide⟩), true)
  else
    (Decision.unknown, false)

def isRetry (d : Decision) : Bool :=
  match d with
  | Decision.retry _ => true
  | _ => false

def isAuthorityDecision (d : Decision) : Bool :=
  match d with
  | Decision.unknown | Decision.conflict | Decision.mismatch => false
  | _ => true

def decideWalletSuccess (f : Facts) : Decision × Bool :=
  if f.http != Http.h200
      || f.hasError
      || f.code != Code.none
      || f.ok == Flag.no
      || f.success == Flag.no
      || f.halted == Flag.yes
      || f.nonceBad
      || f.attestedBad
      || !(f.state == State.absent || f.state == State.done)
      || !(f.status == Status.absent || f.status == Status.included)
      || (f.ok != Flag.yes && f.success != Flag.yes) then
    (Decision.unknown, false)
  else
    match f.lane with
    | Lane.mine =>
      if f.ok == Flag.yes && f.attested.isSome && f.tx == Tx.none then
        (Decision.mined, true)
      else
        (Decision.unknown, false)
    | Lane.answer =>
      if f.tx == Tx.answer then
        (Decision.include, true)
      else
        (Decision.unknown, false)
    | Lane.judge =>
      if f.tx == Tx.judge then
        (Decision.include, true)
      else
        (Decision.unknown, false)

def isRejectedLane (f : Facts) : Bool :=
  match f.lane with
  | Lane.answer => f.http == Http.h409 && f.code == Code.answerDuplicate
  | Lane.judge =>
    (f.http == Http.h400 || f.http == Http.h403 || f.http == Http.h409)
      && f.code == Code.judgeDenied
  | Lane.mine => false

def isProcessedLane (f : Facts) : Bool :=
  match f.lane with
  | Lane.answer => f.code == Code.staleSeed || f.code == Code.length
  | Lane.judge => f.code == Code.sealedGrade
  | Lane.mine => false

def nonMineEligible (f : Facts) : Bool :=
  f.lane != Lane.mine
    && f.tx == Tx.none
    && !f.nonceBad
    && !f.attestedBad
    && f.attested.isNone
    && f.ok != Flag.yes
    && f.success != Flag.yes
    && isAbsentOrNo f.processed
    && f.checkpoint != Flag.yes
    && f.window != Flag.yes
    && (f.state == State.absent || (f.source == Source.bound && f.state == State.done))

def refusalRetryDelay (f : Facts) (min : Option U64) : U64 :=
  let fallback : U64 := if f.http == Http.h429 then ⟨5, by decide⟩ else ⟨30, by decide⟩
  let delay := min.getD fallback
  if delay.val == 0 then ⟨1, by decide⟩ else delay

def decideWalletTerminal (f : Facts) : Decision × Bool :=
  if nonMineEligible f && isRejectedLane f then
    if f.nonce.isSome || f.halted == Flag.yes || !isRejectedCompatibleStatus f.status then
      (Decision.conflict, false)
    else
      (Decision.reject, true)
  else if nonMineEligible f
      && f.source == Source.bound
      && f.state == State.done
      && (f.http == Http.h200 || f.http == Http.h400)
      && isProcessedLane f then
    if f.halted == Flag.yes || !isRejectedCompatibleStatus f.status then
      (Decision.conflict, false)
    else if positiveNonce f.nonce then
      (Decision.processed, true)
    else
      (Decision.processedUncertain, true)
  else
    decideWalletSuccess f

def dupFlightOr202Conflict (f : Facts) : Bool :=
  f.code == Code.duplicateFlight
    || f.tx != Tx.none
    || f.ok == Flag.no
    || f.success == Flag.no
    || f.accepted == Flag.no
    || f.queued == Flag.no
    || f.processed == Flag.yes
    || f.halted == Flag.yes
    || f.checkpoint == Flag.yes
    || f.window == Flag.yes
    || f.nonce.isSome
    || f.nonceBad
    || f.attested.isSome
    || f.attestedBad
    || (f.http == Http.h202 && (f.hasError || f.code != Code.none))
    || f.job == Binding.invalid
    || f.job == Binding.mismatch

def errorConflict (f : Facts) : Bool :=
  (f.code != Code.none || f.hasError)
    && (f.ok == Flag.yes
      || f.success == Flag.yes
      || f.processed == Flag.yes
      || f.checkpoint == Flag.yes
      || f.window == Flag.yes
      || f.tx != Tx.none
      || f.attested.isSome
      || f.attestedBad
      || f.nonceBad
      || isAcceptedOrProcessingStatus f.status)

def decideWalletAfter408 (f : Facts) (min : Option U64) : Decision × Bool :=
  if f.source == Source.bound && (f.job == Binding.mismatch || f.job == Binding.invalid) then
    (Decision.mismatch, false)
  else if f.decode == Decode.expiryOpposition then
    (Decision.conflict, false)
  else if f.decode != Decode.object then
    (Decision.unknown, false)
  else if f.code == Code.conflict || f.nestedOpposition || anyFlagInvalid f then
    (Decision.conflict, false)
  else if pending f then
    if f.source == Source.bound && f.job == Binding.absent then
      (Decision.pendingBound, true)
    else
      (Decision.queue, true)
  else if f.http == Http.h202 || f.code == Code.duplicateFlight then
    if dupFlightOr202Conflict f then
      (Decision.conflict, false)
    else
      (Decision.unknown, false)
  else if f.source == Source.bound && f.state != State.done then
    (Decision.unknown, false)
  else if f.source == Source.submit
      && (f.http == Http.h429
        || (f.lane != Lane.mine
          && f.http == Http.h503
          && (f.code == Code.closing || f.code == Code.exactHalt))) then
    if cleanRefusalBody f then
      (Decision.retry (refusalRetryDelay f min), true)
    else
      (Decision.conflict, false)
  else if f.job != Binding.absent
      || f.accepted == Flag.yes
      || f.queued == Flag.yes
      || isPendingState f.state then
    (Decision.conflict, false)
  else if errorConflict f then
    (Decision.conflict, false)
  else
    decideWalletTerminal f

def decideWallet (f : Facts) (min : Option U64) : Decision × Bool :=
  if f.source == Source.bound && !f.boundCurrent then
    (Decision.mismatch, false)
  else if f.source == Source.bound && f.lane != Lane.mine && f.http == Http.h408 then
    if f.decode == Decode.expiryOpposition then
      (Decision.conflict, false)
    else if f.decode != Decode.object then
      (Decision.unknown, false)
    else if f.state == State.expired || f.code == Code.expired then
      if expiryOpposes f || f.disputed then
        (Decision.conflict, false)
      else if f.state == State.expired && f.code == Code.expired && f.expiryFlat then
        (Decision.expire, true)
      else
        (Decision.unknown, false)
    else
      decideWalletAfter408 f min
  else
    decideWalletAfter408 f min

def computeScope (f : Facts) (decision : Decision) (min : Option U64) : Scope :=
  if f.source == Source.registration then
    Scope.none
  else if min.isSome && f.http == Http.h202 && pending f then
    Scope.resource
  else if min.isSome
      && f.source == Source.submit
      && f.http == Http.h503
      && (f.lane == Lane.answer || f.lane == Lane.judge)
      && f.code == Code.exactHalt
      && isRetry decision then
    Scope.answerJudgeEffects
  else if min.isSome || f.http == Http.h429 then
    Scope.account
  else
    Scope.none

def decide (f : Facts) : ResultFacts :=
  let min := minimum f.header f.body
  let pair := match f.source with
    | Source.receipt => decideReceipt f
    | Source.registration => decideRegistration f min
    | Source.submit | Source.bound => decideWallet f min
  let scope := computeScope f pair.1 min
  { decision := pair.1, scope := scope, minimum := min, usable := pair.2 }

private theorem eq_of_not_bne [BEq α] [LawfulBEq α] {a b : α} (h : ¬((a != b) = true)) : a = b := by
  cases hEq : (a == b) with
  | true => exact eq_of_beq hEq
  | false =>
    exfalso
    apply h
    simp [bne, hEq]

private theorem eq_of_bne_false [BEq α] [LawfulBEq α] {a b : α} (h : (a != b) = false) : a = b :=
  eq_of_not_bne (by simp [h])

theorem minimum_dominates_both (a b : Option U64) :
    (∀ x, a = some x → ∃ m, minimum a b = some m ∧ x.val ≤ m.val) ∧
    (∀ y, b = some y → ∃ m, minimum a b = some m ∧ y.val ≤ m.val) ∧
    (a = none ∧ b = none → minimum a b = none) ∧
    (∀ m, minimum a b = some m → a = some m ∨ b = some m) := by
  cases a with
  | none =>
    cases b with
    | none => simp [minimum]
    | some y =>
      refine ⟨?_, ?_, ?_, ?_⟩
      · intro x h; cases h
      · intro y' h; injection h with hEq; subst hEq; exact ⟨y, rfl, Nat.le_refl _⟩
      · intro h; cases h.2
      · intro m h; simp [minimum] at h; exact Or.inr (congrArg some h)
  | some x =>
    cases b with
    | none =>
      refine ⟨?_, ?_, ?_, ?_⟩
      · intro x' h; injection h with hEq; subst hEq; exact ⟨x, rfl, Nat.le_refl _⟩
      · intro y h; cases h
      · intro h; cases h.1
      · intro m h; simp [minimum] at h; exact Or.inl (congrArg some h)
    | some y =>
      refine ⟨?_, ?_, ?_, ?_⟩
      · intro x' h
        injection h with hEq; subst hEq
        unfold minimum
        by_cases hGe : x.val ≥ y.val
        · exact ⟨x, by simp [hGe], Nat.le_refl _⟩
        · exact ⟨y, by simp [hGe], by omega⟩
      · intro y' h
        injection h with hEq; subst hEq
        unfold minimum
        by_cases hGe : x.val ≥ y.val
        · exact ⟨x, by simp [hGe], hGe⟩
        · exact ⟨y, by simp [hGe], Nat.le_refl _⟩
      · intro h; cases h.1
      · intro m h
        unfold minimum at h
        by_cases hGe : x.val ≥ y.val
        · simp [hGe] at h; exact Or.inl (congrArg some h)
        · simp [hGe] at h; exact Or.inr (congrArg some h)

theorem registration_floor_saturates (received delay : U64) :
    received.val ≤ (registrationFloor received delay).val ∧
    (registrationFloor received delay).val ≤ u64Max ∧
    (let extra := if delay.val != 0 then 1 else 0
     if received.val + delay.val + extra < u64Bound then
       (registrationFloor received delay).val = received.val + delay.val + extra
     else
       (registrationFloor received delay).val = u64Max) := by
  have hRec : received.val < 2 ^ 64 := received.isLt
  have hDel : delay.val < 2 ^ 64 := delay.isLt
  unfold registrationFloor u64SaturatingAdd u64Max u64Bound
  by_cases hZero : delay.val = 0
  · simp only [hZero, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, Nat.add_zero, hRec, ↓reduceDIte]
    exact ⟨Nat.le_refl _, by omega, by trivial⟩
  · have hNe : (delay.val != 0) = true := by simp [hZero]
    simp only [hNe, ↓reduceIte]
    by_cases h1 : received.val + delay.val < 2 ^ 64
    · simp only [h1, ↓reduceDIte]
      by_cases h2 : received.val + delay.val + 1 < 2 ^ 64
      · simp only [h2, ↓reduceDIte, ↓reduceIte]
        exact ⟨by omega, by omega, by trivial⟩
      · simp only [h2, ↓reduceDIte, ↓reduceIte]
        exact ⟨by omega, by omega, by trivial⟩
    · simp only [h1, ↓reduceDIte]
      have hMax : ¬ (2 ^ 64 - 1 + 1 < 2 ^ 64) := by omega
      have hSum : ¬ (received.val + delay.val + 1 < 2 ^ 64) := by omega
      simp only [hMax, hSum, ↓reduceDIte, ↓reduceIte]
      exact ⟨by omega, by omega, by trivial⟩

private theorem decideReceipt_contradiction (f : Facts)
    (h : f.code = Code.conflict ∨ f.nestedOpposition = true ∨ f.decode = Decode.expiryOpposition ∨ anyFlagInvalid f = true) :
    isAuthorityDecision (decideReceipt f).1 = false ∧ (decideReceipt f).2 = false := by
  unfold decideReceipt
  split
  · exact ⟨rfl, rfl⟩
  · rename_i h1
    split
    · exact ⟨rfl, rfl⟩
    · split
      · exact ⟨rfl, rfl⟩
      · have hBad : (f.nestedOpposition || f.code == Code.conflict || anyFlagInvalid f) = true := by
          rcases h with h | h | h | h
          · simp [h]
          · simp [h]
          · exfalso; exact h1 (by simp [h])
          · simp [h]
        split
        · simp [isAuthorityDecision]
        · split
          · exact ⟨rfl, rfl⟩
          · have hFail : receiptConflict f = true := by
              unfold receiptConflict
              rcases h with h | h | h | h
              · simp [h]
              · simp [h]
              · exfalso; exact h1 (by simp [h])
              · simp [h]
            simp [hFail, isAuthorityDecision]

private theorem decideRegistration_contradiction (f : Facts) (min : Option U64)
    (h : f.code = Code.conflict ∨ f.nestedOpposition = true ∨ f.decode = Decode.expiryOpposition ∨ anyFlagInvalid f = true) :
    isAuthorityDecision (decideRegistration f min).1 = false ∧ (decideRegistration f min).2 = false := by
  unfold decideRegistration
  split
  · exact ⟨rfl, rfl⟩
  · rename_i h1
    split
    · exact ⟨rfl, rfl⟩
    · have hBad : (f.nestedOpposition || f.code == Code.conflict || anyFlagInvalid f) = true := by
        rcases h with h | h | h | h
        · simp [h]
        · simp [h]
        · exfalso; exact h1 (by simp [h])
        · simp [h]
      simp [hBad, isAuthorityDecision]

private theorem decideWalletAfter408_contradiction (f : Facts) (min : Option U64)
    (h : f.code = Code.conflict ∨ f.nestedOpposition = true ∨ f.decode = Decode.expiryOpposition ∨ anyFlagInvalid f = true) :
    isAuthorityDecision (decideWalletAfter408 f min).1 = false ∧ (decideWalletAfter408 f min).2 = false := by
  unfold decideWalletAfter408
  split
  · exact ⟨rfl, rfl⟩
  · split
    · exact ⟨rfl, rfl⟩
    · rename_i h1
      split
      · exact ⟨rfl, rfl⟩
      · have hBad : (f.code == Code.conflict || f.nestedOpposition || anyFlagInvalid f) = true := by
          rcases h with h | h | h | h
          · simp [h]
          · simp [h]
          · exfalso; exact h1 (by simp [h])
          · simp [h]
        simp [hBad, isAuthorityDecision]

private theorem decideWallet_contradiction (f : Facts) (min : Option U64)
    (h : f.code = Code.conflict ∨ f.nestedOpposition = true ∨ f.decode = Decode.expiryOpposition ∨ anyFlagInvalid f = true) :
    isAuthorityDecision (decideWallet f min).1 = false ∧ (decideWallet f min).2 = false := by
  unfold decideWallet
  split
  · exact ⟨rfl, rfl⟩
  · split
    · split
      · exact ⟨rfl, rfl⟩
      · rename_i h1
        split
        · exact ⟨rfl, rfl⟩
        · split
          · have hOpp : expiryOpposes f = true := by
              unfold expiryOpposes
              rcases h with h | h | h | h
              · simp [h]
              · simp [h]
              · exfalso; exact h1 (by simp [h])
              · simp [h]
            simp [hOpp, isAuthorityDecision]
          · exact decideWalletAfter408_contradiction f min h
    · exact decideWalletAfter408_contradiction f min h

theorem contradiction_no_replay (f : Facts)
    (h : f.code = Code.conflict ∨ f.nestedOpposition = true ∨ f.decode = Decode.expiryOpposition ∨ anyFlagInvalid f = true) :
    isAuthorityDecision (decide f).decision = false ∧ (decide f).usable = false := by
  unfold decide
  cases hSrc : f.source with
  | receipt => exact decideReceipt_contradiction f h
  | registration => exact decideRegistration_contradiction f _ h
  | submit => exact decideWallet_contradiction f _ h
  | bound => exact decideWallet_contradiction f _ h

private theorem decideWallet_bad (f : Facts) (min : Option U64) (hDec : f.decode = Decode.bad) :
    isAuthorityDecision (decideWallet f min).1 = false ∧ (decideWallet f min).2 = false := by
  unfold decideWallet
  split
  · exact ⟨rfl, rfl⟩
  · split
    · simp [hDec, isAuthorityDecision]
    · unfold decideWalletAfter408
      split
      · exact ⟨rfl, rfl⟩
      · simp [hDec, isAuthorityDecision]

theorem malformed_no_authority (f : Facts)
    (h : f.decode ≠ Decode.object ∨ anyFlagInvalid f = true) :
    isAuthorityDecision (decide f).decision = false ∧ (decide f).usable = false := by
  cases h with
  | inr hInv =>
    exact contradiction_no_replay f (Or.inr (Or.inr (Or.inr hInv)))
  | inl hNotObj =>
    cases hDec : f.decode with
    | object => exact absurd hDec hNotObj
    | expiryOpposition =>
      exact contradiction_no_replay f (Or.inr (Or.inr (Or.inl hDec)))
    | bad =>
      unfold decide
      cases hSrc : f.source with
      | receipt => simp [decideReceipt, hDec, isAuthorityDecision]
      | registration => simp [decideRegistration, hDec, isAuthorityDecision]
      | submit => exact decideWallet_bad f _ hDec
      | bound => exact decideWallet_bad f _ hDec

private theorem decideWalletSuccess_range (f : Facts) :
    (decideWalletSuccess f).1 = Decision.unknown ∨
    (decideWalletSuccess f).1 = Decision.mined ∨
    (decideWalletSuccess f).1 = Decision.include := by
  unfold decideWalletSuccess
  split
  · exact Or.inl rfl
  · cases f.lane with
    | mine =>
      dsimp only
      split
      · exact Or.inr (Or.inl rfl)
      · exact Or.inl rfl
    | answer =>
      dsimp only
      split
      · exact Or.inr (Or.inr rfl)
      · exact Or.inl rfl
    | judge =>
      dsimp only
      split
      · exact Or.inr (Or.inr rfl)
      · exact Or.inl rfl

private theorem decideWalletTerminal_range (f : Facts) :
    (decideWalletTerminal f).1 = Decision.conflict ∨
    (decideWalletTerminal f).1 = Decision.reject ∨
    (decideWalletTerminal f).1 = Decision.processed ∨
    (decideWalletTerminal f).1 = Decision.processedUncertain ∨
    (decideWalletTerminal f).1 = Decision.unknown ∨
    (decideWalletTerminal f).1 = Decision.mined ∨
    (decideWalletTerminal f).1 = Decision.include := by
  unfold decideWalletTerminal
  split
  · split
    · exact Or.inl rfl
    · exact Or.inr (Or.inl rfl)
  · split
    · split
      · exact Or.inl rfl
      · split
        · exact Or.inr (Or.inr (Or.inl rfl))
        · exact Or.inr (Or.inr (Or.inr (Or.inl rfl)))
    · rcases decideWalletSuccess_range f with h | h | h
      · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h))))
      · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h)))))
      · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr h)))))

private theorem decideWalletAfter408_no_expire (f : Facts) (min : Option U64) :
    (decideWalletAfter408 f min).1 ≠ Decision.expire := by
  unfold decideWalletAfter408
  split; · simp
  split; · simp
  split; · simp
  split; · simp
  split; · split <;> simp
  split; · split <;> simp
  split; · simp
  split; · split <;> simp
  split; · simp
  split; · simp
  rcases decideWalletTerminal_range f with h | h | h | h | h | h | h <;> simp [h]

private theorem decideWalletAfter408_no_receiptFinal (f : Facts) (min : Option U64) :
    (decideWalletAfter408 f min).1 ≠ Decision.receiptFinal := by
  unfold decideWalletAfter408
  split; · simp
  split; · simp
  split; · simp
  split; · simp
  split; · split <;> simp
  split; · split <;> simp
  split; · simp
  split; · split <;> simp
  split; · simp
  split; · simp
  rcases decideWalletTerminal_range f with h | h | h | h | h | h | h <;> simp [h]

private theorem decideReceipt_mismatch_not_usable (f : Facts)
    (h : (decideReceipt f).1 = Decision.mismatch) :
    (decideReceipt f).2 = false := by
  unfold decideReceipt at h ⊢
  repeat (first | split at h | cases h | simp_all)

private theorem decideRegistration_no_mismatch (f : Facts) (min : Option U64) :
    (decideRegistration f min).1 ≠ Decision.mismatch := by
  unfold decideRegistration
  repeat (first | split | simp)

private theorem decideWalletAfter408_mismatch_not_usable (f : Facts) (min : Option U64)
    (h : (decideWalletAfter408 f min).1 = Decision.mismatch) :
    (decideWalletAfter408 f min).2 = false := by
  unfold decideWalletAfter408 at h ⊢
  split at h
  · rename_i h0; simp [h0]
  · exfalso
    split at h; · cases h
    split at h; · cases h
    split at h; · cases h
    split at h; · split at h <;> cases h
    split at h; · split at h <;> cases h
    split at h; · cases h
    split at h; · split at h <;> cases h
    split at h; · cases h
    split at h; · cases h
    rcases decideWalletTerminal_range f with ht | ht | ht | ht | ht | ht | ht <;> rw [ht] at h <;> cases h

private theorem decideWallet_mismatch_not_usable (f : Facts) (min : Option U64)
    (h : (decideWallet f min).1 = Decision.mismatch) :
    (decideWallet f min).2 = false := by
  unfold decideWallet at h ⊢
  split at h
  · rename_i h0; simp [h0]
  · rename_i h0
    simp only [h0]
    split at h
    · rename_i h408
      simp only [h408, ↓reduceIte]
      split at h; · cases h
      · rename_i hd1
        simp only [hd1]
        split at h; · cases h
        · rename_i hd2
          simp only [hd2]
          split at h
          · split at h; · cases h
            split at h <;> cases h
          · rename_i he
            simp only [he]
            exact decideWalletAfter408_mismatch_not_usable f min h
    · rename_i h408
      simp only [h408]
      exact decideWalletAfter408_mismatch_not_usable f min h

theorem mismatch_not_usable (f : Facts)
    (h : (decide f).decision = Decision.mismatch) :
    (decide f).usable = false := by
  unfold decide at h ⊢
  cases hSrc : f.source with
  | receipt =>
    simp only [hSrc] at h ⊢
    exact decideReceipt_mismatch_not_usable f h
  | registration =>
    simp only [hSrc] at h
    exact absurd h (decideRegistration_no_mismatch f _)
  | submit =>
    simp only [hSrc] at h ⊢
    exact decideWallet_mismatch_not_usable f _ h
  | bound =>
    simp only [hSrc] at h ⊢
    exact decideWallet_mismatch_not_usable f _ h

private theorem decideWalletAfter408_queue_implies_pending (f : Facts) (min : Option U64)
    (h : (decideWalletAfter408 f min).1 = Decision.queue ∨ (decideWalletAfter408 f min).1 = Decision.pendingBound) :
    pending f = true := by
  cases hp : pending f with
  | true => rfl
  | false =>
    exfalso
    unfold decideWalletAfter408 at h
    rcases h with h | h <;> (
      split at h; · cases h
      split at h; · cases h
      split at h; · cases h
      split at h; · cases h
      simp only [hp, Bool.false_eq_true, ↓reduceIte] at h
      split at h; · split at h <;> cases h
      split at h; · cases h
      split at h; · split at h <;> cases h
      split at h; · cases h
      split at h; · cases h
      rcases decideWalletTerminal_range f with ht | ht | ht | ht | ht | ht | ht <;> rw [ht] at h <;> cases h)

private theorem decideWallet_queue_implies_pending (f : Facts) (min : Option U64)
    (h : (decideWallet f min).1 = Decision.queue ∨ (decideWallet f min).1 = Decision.pendingBound) :
    pending f = true := by
  unfold decideWallet at h
  split at h
  · rcases h with h | h <;> cases h
  · split at h
    · split at h
      · rcases h with h | h <;> cases h
      · split at h
        · rcases h with h | h <;> cases h
        · split at h
          · rcases h with h | h
            · split at h
              · cases h
              · split at h <;> cases h
            · split at h
              · cases h
              · split at h <;> cases h
          · exact decideWalletAfter408_queue_implies_pending f min h
    · exact decideWalletAfter408_queue_implies_pending f min h

theorem queue_implies_pending (f : Facts)
    (h : (decide f).decision = Decision.queue ∨ (decide f).decision = Decision.pendingBound) :
    pending f = true := by
  unfold decide at h
  cases hSrc : f.source with
  | receipt =>
    simp only [hSrc, decideReceipt] at h
    rcases h with h | h <;> repeat (first | split at h | cases h)
  | registration =>
    simp only [hSrc, decideRegistration] at h
    rcases h with h | h <;> repeat (first | split at h | cases h)
  | submit =>
    simp only [hSrc] at h
    exact decideWallet_queue_implies_pending f _ h
  | bound =>
    simp only [hSrc] at h
    exact decideWallet_queue_implies_pending f _ h

private theorem computeScope_resource_cond (f : Facts) (d : Decision) (min : Option U64)
    (h : computeScope f d min = Scope.resource) :
    min.isSome = true ∧ f.http = Http.h202 ∧ pending f = true := by
  unfold computeScope at h
  split at h; · cases h
  split at h
  · rename_i hCond
    simp only [Bool.and_eq_true, beq_iff_eq] at hCond
    exact ⟨hCond.1.1, hCond.1.2, hCond.2⟩
  · split at h; · cases h
    split at h <;> cases h

theorem resource_scope_requires_bound_pending (f : Facts)
    (h : (decide f).scope = Scope.resource) :
    pending f = true ∧
    f.http = Http.h202 ∧
    (decide f).minimum.isSome = true ∧
    ((f.source = Source.submit ∧ f.job = Binding.newSafe) ∨
     (f.source = Source.bound ∧ f.boundCurrent = true ∧
       (f.job = Binding.exact ∨
         (f.job = Binding.absent ∧ f.code = Code.none ∧ f.hasError = false ∧ isPendingState f.state = true)))) := by
  have hMin : (minimum f.header f.body).isSome = true ∧ f.http = Http.h202 ∧ pending f = true :=
    computeScope_resource_cond f _ _ h
  rcases hMin with ⟨hM, hHttp, hPend⟩
  refine ⟨hPend, hHttp, hM, ?_⟩
  unfold pending at hPend
  split at hPend
  · cases hPend
  · rename_i hNotFail
    simp only [Bool.or_eq_true, Bool.not_eq_true', not_or, Bool.not_eq_false] at hNotFail
    have hJob := hNotFail.2
    unfold pendingJobCompatible at hJob
    cases hSrc : f.source with
    | submit =>
      simp only [hSrc, beq_iff_eq] at hJob
      exact Or.inl ⟨rfl, hJob⟩
    | bound =>
      simp only [hSrc, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, Bool.not_eq_true'] at hJob
      rcases hJob with ⟨hBc, hExact | hAbs⟩
      · exact Or.inr ⟨rfl, hBc, Or.inl hExact⟩
      · exact Or.inr ⟨rfl, hBc, Or.inr ⟨hAbs.1.1.1.1, hAbs.1.1.2, hAbs.1.2, hAbs.2⟩⟩
    | receipt => simp [hSrc] at hJob
    | registration => simp [hSrc] at hJob

private theorem decideWallet_expiry (f : Facts) (min : Option U64)
    (h : (decideWallet f min).1 = Decision.expire) :
    f.source = Source.bound ∧
    f.lane ≠ Lane.mine ∧
    f.http = Http.h408 ∧
    f.decode = Decode.object ∧
    f.boundCurrent = true ∧
    f.disputed = false ∧
    f.expiryFlat = true ∧
    f.state = State.expired ∧
    f.code = Code.expired ∧
    expiryOpposes f = false := by
  unfold decideWallet at h
  split at h
  · cases h
  · rename_i hNotUnbound
    split at h
    · rename_i h408
      simp only [Bool.and_eq_true, beq_iff_eq, bne_iff_ne] at h408
      have hSrc : f.source = Source.bound := h408.1.1
      have hBc : f.boundCurrent = true := by
        simp only [hSrc, beq_self_eq_true, Bool.true_and, Bool.not_eq_true', Bool.not_eq_false] at hNotUnbound
        exact hNotUnbound
      split at h
      · cases h
      · split at h
        · cases h
        · rename_i _ hObjRaw
          have hObj : f.decode = Decode.object := eq_of_not_bne hObjRaw
          split at h
          · split at h
            · cases h
            · rename_i hNotOpp
              simp only [Bool.or_eq_true, not_or, Bool.not_eq_true] at hNotOpp
              split at h
              · rename_i hCanon
                simp only [Bool.and_eq_true, beq_iff_eq] at hCanon
                exact ⟨hSrc, h408.1.2, h408.2, hObj, hBc, hNotOpp.2, hCanon.2, hCanon.1.1, hCanon.1.2, hNotOpp.1⟩
              · cases h
          · exact absurd h (decideWalletAfter408_no_expire f min)
    · exact absurd h (decideWalletAfter408_no_expire f min)

theorem expiry_only_bound_undisputed (f : Facts)
    (h : (decide f).decision = Decision.expire) :
    f.source = Source.bound ∧
    f.lane ≠ Lane.mine ∧
    f.http = Http.h408 ∧
    f.decode = Decode.object ∧
    f.boundCurrent = true ∧
    f.disputed = false ∧
    f.expiryFlat = true ∧
    f.state = State.expired ∧
    f.code = Code.expired ∧
    expiryOpposes f = false := by
  unfold decide at h
  cases hSrc : f.source with
  | receipt =>
    simp only [hSrc, decideReceipt] at h
    repeat (first | split at h | cases h)
  | registration =>
    simp only [hSrc, decideRegistration] at h
    repeat (first | split at h | cases h)
  | submit =>
    simp only [hSrc] at h
    have hRes := decideWallet_expiry f _ h
    rw [hSrc] at hRes
    exact hRes
  | bound =>
    simp only [hSrc] at h
    have hRes := decideWallet_expiry f _ h
    rw [hSrc] at hRes
    exact hRes

theorem dispute_survives_clean_expiry (f : Facts)
    (hDisp : f.disputed = true) :
    (decide f).decision ≠ Decision.expire ∧
    (f.source = Source.bound →
     f.lane ≠ Lane.mine →
     f.http = Http.h408 →
     f.decode = Decode.object →
     f.boundCurrent = true →
     f.state = State.expired →
     f.code = Code.expired →
     (decide f).decision = Decision.conflict ∧ (decide f).usable = false) := by
  refine ⟨?_, ?_⟩
  · intro hExp
    have hRes := expiry_only_bound_undisputed f hExp
    rw [hDisp] at hRes
    cases hRes.2.2.2.2.2.1
  · intro hSrc hLane hHttp hDec hBc hSt hCode
    unfold decide decideWallet
    have hLaneBne : (f.lane != Lane.mine) = true := by simp [hLane]
    simp [hSrc, hLaneBne, hHttp, hDec, hBc, hSt, hCode, hDisp]

private theorem decideWallet_no_receiptFinal (f : Facts) (min : Option U64) :
    (decideWallet f min).1 ≠ Decision.receiptFinal := by
  unfold decideWallet
  split; · simp
  split
  · split; · simp
    split; · simp
    split
    · split; · simp
      split <;> simp
    · exact decideWalletAfter408_no_receiptFinal f min
  · exact decideWalletAfter408_no_receiptFinal f min

theorem failure_not_receipt_final (f : Facts)
    (h : f.source ≠ Source.receipt
      ∨ f.http ≠ Http.h200
      ∨ f.decode ≠ Decode.object
      ∨ f.boundCurrent = false
      ∨ f.addressMatches = false
      ∨ f.tx ≠ Tx.exactReceipt
      ∨ f.ok = Flag.no
      ∨ f.success = Flag.no
      ∨ f.accepted = Flag.no
      ∨ f.processed = Flag.no
      ∨ f.queued = Flag.yes
      ∨ f.halted = Flag.yes
      ∨ (f.state ≠ State.absent ∧ f.state ≠ State.done)
      ∨ f.hasError = true
      ∨ f.nestedOpposition = true
      ∨ f.code ≠ Code.none
      ∨ f.nonceBad = true
      ∨ anyFlagInvalid f = true
      ∨ positiveNonce f.nonce = false
      ∨ f.status ≠ Status.included
      ∨ f.checkpoint ≠ Flag.yes) :
    (decide f).decision ≠ Decision.receiptFinal := by
  intro hFinal
  have hReq :
      f.source = Source.receipt ∧
      f.http = Http.h200 ∧
      f.decode = Decode.object ∧
      f.boundCurrent = true ∧
      f.addressMatches = true ∧
      f.tx = Tx.exactReceipt ∧
      f.ok ≠ Flag.no ∧
      f.success ≠ Flag.no ∧
      f.accepted ≠ Flag.no ∧
      f.processed ≠ Flag.no ∧
      f.queued ≠ Flag.yes ∧
      f.halted ≠ Flag.yes ∧
      (f.state = State.absent ∨ f.state = State.done) ∧
      f.hasError = false ∧
      f.nestedOpposition = false ∧
      f.code = Code.none ∧
      f.nonceBad = false ∧
      anyFlagInvalid f = false ∧
      positiveNonce f.nonce = true ∧
      f.status = Status.included ∧
      f.checkpoint = Flag.yes := by
    unfold decide at hFinal
    cases hSrc : f.source with
    | registration =>
      simp only [hSrc, decideRegistration] at hFinal
      repeat (first | split at hFinal | cases hFinal)
    | submit =>
      simp only [hSrc] at hFinal
      exact absurd hFinal (decideWallet_no_receiptFinal f _)
    | bound =>
      simp only [hSrc] at hFinal
      exact absurd hFinal (decideWallet_no_receiptFinal f _)
    | receipt =>
      simp only [hSrc, decideReceipt] at hFinal
      split at hFinal
      · cases hFinal
      · split at hFinal
        · cases hFinal
        · rename_i _ hObjRaw
          have hObj : f.decode = Decode.object := eq_of_not_bne hObjRaw
          split at hFinal
          · cases hFinal
          · rename_i hNotMis
            simp only [Bool.or_eq_true, Bool.not_eq_true', not_or, Bool.not_eq_false] at hNotMis
            split at hFinal
            · split at hFinal <;> cases hFinal
            · rename_i h200Raw
              have h200 : f.http = Http.h200 := eq_of_not_bne h200Raw
              split at hFinal
              · cases hFinal
              · rename_i hTxRaw
                have hTx : f.tx = Tx.exactReceipt := eq_of_not_bne hTxRaw
                split at hFinal
                · cases hFinal
                · rename_i hNoFail
                  unfold receiptConflict at hNoFail
                  simp only [Bool.or_eq_true, Bool.not_eq_true', beq_iff_eq, not_or, Bool.not_eq_true, Bool.not_eq_false] at hNoFail
                  have hCodeNone : f.code = Code.none := eq_of_bne_false hNoFail.1.1.1.1.1.1.1.1.1.1.2
                  split at hFinal
                  · cases hFinal
                  · rename_i hPos
                    simp only [Bool.not_eq_true', Bool.not_eq_false] at hPos
                    cases hSt : f.status with
                    | included =>
                      simp only [hSt] at hFinal
                      split at hFinal
                      · rename_i hCk
                        simp only [beq_iff_eq] at hCk
                        exact ⟨rfl, h200, hObj, hNotMis.1.1.1.1.1.1, hNotMis.1.1.1.1.1.2, hTx,
                          hNoFail.1.1.1.1.1.1.2, hNoFail.1.1.1.1.1.2, hNoFail.1.1.1.1.2,
                          hNoFail.1.1.1.2, hNoFail.1.1.2, hNoFail.1.2, hNoFail.2,
                          hNoFail.1.1.1.1.1.1.1.1.1.2, hNoFail.1.1.1.1.1.1.1.1.1.1.1, hCodeNone,
                          hNoFail.1.1.1.1.1.1.1.1.2, hNoFail.1.1.1.1.1.1.1.2, hPos, rfl, hCk⟩
                      · split at hFinal <;> cases hFinal
                    | rejected =>
                      simp only [hSt] at hFinal
                      split at hFinal <;> cases hFinal
                    | _ => simp [hSt] at hFinal
  rcases hReq with ⟨r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12, r13, r14, r15, r16, r17, r18, r19, r20, r21⟩
  rcases h with h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h <;> simp_all

private theorem decideWalletTerminal_processed_requires_nonce (f : Facts)
    (hw : (decideWalletTerminal f).1 = Decision.processed) :
    f.source = Source.bound ∧ f.state = State.done ∧ f.nonceBad = false ∧ ∃ n, f.nonce = some n ∧ n.val > 0 := by
  unfold decideWalletTerminal at hw
  split at hw
  · split at hw <;> cases hw
  split at hw
  · rename_i hProc
    split at hw
    · cases hw
    · split at hw
      · rename_i hPos
        simp only [Bool.and_eq_true, beq_iff_eq] at hProc
        have hNm : nonMineEligible f = true := hProc.1.1.1.1
        have hSrc : f.source = Source.bound := hProc.1.1.1.2
        have hSt : f.state = State.done := hProc.1.1.2
        unfold nonMineEligible at hNm
        simp only [Bool.and_eq_true, Bool.not_eq_true'] at hNm
        have hNb : f.nonceBad = false := hNm.1.1.1.1.1.1.1.1.2
        cases hN : f.nonce with
        | none => simp [positiveNonce, hN] at hPos
        | some v =>
          simp only [positiveNonce, hN, decide_eq_true_eq] at hPos
          exact ⟨hSrc, hSt, hNb, ⟨v, rfl, hPos⟩⟩
      · cases hw
  · rcases decideWalletSuccess_range f with hs | hs | hs <;> rw [hs] at hw <;> cases hw

private theorem decideWalletAfter408_processed_requires_nonce (f : Facts) (min : Option U64)
    (hw : (decideWalletAfter408 f min).1 = Decision.processed) :
    f.source = Source.bound ∧ f.state = State.done ∧ f.nonceBad = false ∧ ∃ n, f.nonce = some n ∧ n.val > 0 := by
  unfold decideWalletAfter408 at hw
  split at hw; · cases hw
  split at hw; · cases hw
  split at hw; · cases hw
  split at hw; · cases hw
  split at hw; · split at hw <;> cases hw
  split at hw; · split at hw <;> cases hw
  split at hw; · cases hw
  split at hw; · split at hw <;> cases hw
  split at hw; · cases hw
  split at hw; · cases hw
  exact decideWalletTerminal_processed_requires_nonce f hw

private theorem decideWallet_processed_requires_nonce (f : Facts) (min : Option U64)
    (hw : (decideWallet f min).1 = Decision.processed) :
    f.source = Source.bound ∧ f.state = State.done ∧ f.nonceBad = false ∧ ∃ n, f.nonce = some n ∧ n.val > 0 := by
  unfold decideWallet at hw
  split at hw; · cases hw
  split at hw
  · split at hw; · cases hw
    split at hw; · cases hw
    split at hw
    · split at hw; · cases hw
      split at hw <;> cases hw
    · exact decideWalletAfter408_processed_requires_nonce f min hw
  · exact decideWalletAfter408_processed_requires_nonce f min hw

theorem processed_requires_nonce (f : Facts)
    (h : (decide f).decision = Decision.processed) :
    f.source = Source.bound ∧
    f.state = State.done ∧
    f.nonceBad = false ∧
    ∃ n, f.nonce = some n ∧ n.val > 0 := by
  unfold decide at h
  cases hSrc : f.source with
  | receipt =>
    simp only [hSrc, decideReceipt] at h
    repeat (first | split at h | cases h)
  | registration =>
    simp only [hSrc, decideRegistration] at h
    repeat (first | split at h | cases h)
  | submit =>
    simp only [hSrc] at h
    have hRes := decideWallet_processed_requires_nonce f _ h
    rw [hSrc] at hRes
    exact hRes
  | bound =>
    simp only [hSrc] at h
    have hRes := decideWallet_processed_requires_nonce f _ h
    rw [hSrc] at hRes
    exact hRes

theorem unknown_registration_no_retry (f : Facts)
    (hSrc : f.source = Source.registration) :
    isRetry (decide f).decision = false ∧
    (decide f).scope = Scope.none ∧
    (∀ d, (decide f).decision = Decision.registrationRejected d →
      f.decode = Decode.object ∧
      f.credentialFields = false ∧
      f.badDelay = false ∧
      f.nestedOpposition = false ∧
      f.state = State.absent ∧
      isRejectedCompatibleStatus f.status = true ∧
      isAbsentOrNo f.checkpoint = true ∧
      isAbsentOrNo f.window = true ∧
      f.code ≠ Code.duplicateFlight ∧
      f.code ≠ Code.conflict ∧
      d = (minimum f.header f.body).getD ⟨0, by decide⟩ ∧
      ((f.http = Http.h403 ∧ f.proofFields = true) ∨ (f.http = Http.h429 ∧ f.body.isSome = true))) := by
  refine ⟨?_, ?_, ?_⟩
  · unfold decide
    simp only [hSrc, decideRegistration]
    repeat (first | split | simp [isRetry])
  · unfold decide computeScope
    simp [hSrc]
  · intro d hRej
    unfold decide at hRej
    simp only [hSrc, decideRegistration] at hRej
    split at hRej
    · cases hRej
    · split at hRej
      · cases hRej
      · rename_i _ hObjRaw
        have hObj : f.decode = Decode.object := eq_of_not_bne hObjRaw
        split at hRej
        · cases hRej
        · rename_i hNoConf
          simp only [Bool.or_eq_true, beq_iff_eq, not_or, Bool.not_eq_true] at hNoConf
          split at hRej
          · repeat (first | split at hRej | cases hRej)
          · split at hRej
            · cases hRej
            · rename_i hNoCred
              simp only [Bool.not_eq_true] at hNoCred
              split at hRej
              · cases hRej
              · rename_i hClean
                unfold registrationConflict at hClean
                simp only [Bool.or_eq_true, Bool.not_eq_true', beq_iff_eq, not_or, Bool.not_eq_false, Bool.not_eq_true] at hClean
                have hStateAbs : f.state = State.absent := eq_of_bne_false hClean.1.1.1.1.1.1.1.1.2
                split at hRej
                · cases hRej
                · rename_i hNoBadDelay
                  simp only [Bool.not_eq_true] at hNoBadDelay
                  split at hRej
                  · rename_i hRejCond
                    injection hRej with hDEq
                    simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at hRejCond
                    exact ⟨hObj, hNoCred, hNoBadDelay, hNoConf.1.1, hStateAbs,
                      hClean.1.1.1.1.1.1.1.2, hClean.1.1.1.1.1.1.1.1.1.1.1.2,
                      hClean.1.1.1.1.1.1.1.1.1.1.2, hClean.1.1.1.1.1.1.2,
                      hNoConf.1.2, hDEq.symm, hRejCond⟩
                  · cases hRej

def cleanRefusalWitness : Facts := {
  lane := Lane.answer
  source := Source.submit
  http := Http.h429
  decode := Decode.object
  job := Binding.absent
  tx := Tx.none
  state := State.absent
  status := Status.refused
  code := Code.none
  ok := Flag.absent
  success := Flag.absent
  accepted := Flag.absent
  queued := Flag.absent
  processed := Flag.absent
  halted := Flag.absent
  nonce := none
  attested := none
  nonceBad := false
  attestedBad := false
  nestedOpposition := false
  hasError := false
  expiryFlat := true
  boundCurrent := false
  disputed := false
  addressMatches := false
  credentialFields := false
  validCredentials := false
  proofFields := false
  badDelay := false
  checkpoint := Flag.absent
  window := Flag.absent
  header := some ⟨10, by decide⟩
  body := none
}

theorem clean_refusal_reachable :
    decide cleanRefusalWitness = {
      decision := Decision.retry ⟨10, by decide⟩
      scope := Scope.account
      minimum := some ⟨10, by decide⟩
      usable := true
    } := by
  decide

def canonicalExpiryWitness : Facts := {
  lane := Lane.answer
  source := Source.bound
  http := Http.h408
  decode := Decode.object
  job := Binding.absent
  tx := Tx.none
  state := State.expired
  status := Status.expired
  code := Code.expired
  ok := Flag.absent
  success := Flag.absent
  accepted := Flag.absent
  queued := Flag.absent
  processed := Flag.no
  halted := Flag.absent
  nonce := none
  attested := none
  nonceBad := false
  attestedBad := false
  nestedOpposition := false
  hasError := false
  expiryFlat := true
  boundCurrent := true
  disputed := false
  addressMatches := false
  credentialFields := false
  validCredentials := false
  proofFields := false
  badDelay := false
  checkpoint := Flag.absent
  window := Flag.absent
  header := none
  body := none
}

theorem canonical_expiry_reachable :
    decide canonicalExpiryWitness = {
      decision := Decision.expire
      scope := Scope.none
      minimum := none
      usable := true
    } := by
  decide

private theorem decideWalletSuccess_usable_iff_authority (f : Facts) :
    (decideWalletSuccess f).2 = isAuthorityDecision (decideWalletSuccess f).1 := by
  unfold decideWalletSuccess
  split
  · rfl
  · cases f.lane <;> dsimp only <;> split <;> rfl

private theorem decideWalletTerminal_usable_iff_authority (f : Facts) :
    (decideWalletTerminal f).2 = isAuthorityDecision (decideWalletTerminal f).1 := by
  unfold decideWalletTerminal
  split
  · split <;> rfl
  · split
    · split
      · rfl
      · split <;> rfl
    · exact decideWalletSuccess_usable_iff_authority f

private theorem decideWalletAfter408_usable_iff_authority (f : Facts) (min : Option U64) :
    (decideWalletAfter408 f min).2 = isAuthorityDecision (decideWalletAfter408 f min).1 := by
  unfold decideWalletAfter408
  split; · rfl
  split; · rfl
  split; · rfl
  split; · rfl
  split; · split <;> rfl
  split; · split <;> rfl
  split; · rfl
  split; · split <;> rfl
  split; · rfl
  split; · rfl
  exact decideWalletTerminal_usable_iff_authority f

theorem usable_iff_authority (f : Facts) :
    (decide f).usable = isAuthorityDecision (decide f).decision := by
  unfold decide
  cases f.source with
  | receipt =>
    dsimp only
    unfold decideReceipt
    repeat (first | split | rfl)
  | registration =>
    dsimp only
    unfold decideRegistration
    repeat (first | split | rfl)
  | submit =>
    dsimp only
    unfold decideWallet
    split; · rfl
    split
    · split; · rfl
      split; · rfl
      split
      · split; · rfl
        split <;> rfl
      · exact decideWalletAfter408_usable_iff_authority f _
    · exact decideWalletAfter408_usable_iff_authority f _
  | bound =>
    dsimp only
    unfold decideWallet
    split; · rfl
    split
    · split; · rfl
      split; · rfl
      split
      · split; · rfl
        split <;> rfl
      · exact decideWalletAfter408_usable_iff_authority f _
    · exact decideWalletAfter408_usable_iff_authority f _

private theorem terminal_marker_blocks_pending (f : Facts)
    (h : f.checkpoint = Flag.yes ∨ f.window = Flag.yes) :
    pending f = false := by
  unfold pending pendingCommon
  rcases h with h | h <;> simp [h, isAbsentOrNo]

private theorem terminal_marker_blocks_cleanRefusal (f : Facts)
    (h : f.checkpoint = Flag.yes ∨ f.window = Flag.yes) :
    cleanRefusalBody f = false := by
  unfold cleanRefusalBody
  rcases h with h | h <;> simp [h, isAbsentOrNo]

private theorem terminal_marker_opposes_expiry (f : Facts)
    (h : f.checkpoint = Flag.yes ∨ f.window = Flag.yes) :
    expiryOpposes f = true := by
  unfold expiryOpposes
  rcases h with h | h <;> simp [h, isAbsentOrNo]

private theorem decideWalletAfter408_no_retry_of_terminal_marker (f : Facts) (min : Option U64)
    (h : f.checkpoint = Flag.yes ∨ f.window = Flag.yes) :
    isRetry (decideWalletAfter408 f min).1 = false := by
  have hRef : cleanRefusalBody f = false := terminal_marker_blocks_cleanRefusal f h
  unfold decideWalletAfter408
  split; · rfl
  split; · rfl
  split; · rfl
  split; · rfl
  split; · split <;> rfl
  split; · split <;> rfl
  split; · rfl
  split; · simp [hRef, isRetry]
  split; · rfl
  split; · rfl
  rcases decideWalletTerminal_range f with ht | ht | ht | ht | ht | ht | ht <;> simp [ht, isRetry]

theorem terminal_markers_block_pending_refusal_expiry (f : Facts)
    (h : f.checkpoint = Flag.yes ∨ f.window = Flag.yes) :
    pending f = false ∧
    (decide f).decision ≠ Decision.queue ∧
    (decide f).decision ≠ Decision.pendingBound ∧
    isRetry (decide f).decision = false ∧
    (decide f).decision ≠ Decision.expire ∧
    (decide f).scope ≠ Scope.resource := by
  have hPend : pending f = false := terminal_marker_blocks_pending f h
  have hOpp : expiryOpposes f = true := terminal_marker_opposes_expiry f h
  refine ⟨hPend, ?_, ?_, ?_, ?_, ?_⟩
  · intro hQ
    have hp := queue_implies_pending f (Or.inl hQ)
    rw [hPend] at hp
    cases hp
  · intro hPb
    have hp := queue_implies_pending f (Or.inr hPb)
    rw [hPend] at hp
    cases hp
  · cases hSrc : f.source with
    | receipt =>
      unfold decide
      simp only [hSrc, decideReceipt]
      repeat (first | split | rfl)
    | registration =>
      exact (unknown_registration_no_retry f hSrc).1
    | submit =>
      unfold decide
      simp only [hSrc, decideWallet]
      split; · rfl
      split
      · split; · rfl
        split; · rfl
        split
        · split; · rfl
          split <;> rfl
        · exact decideWalletAfter408_no_retry_of_terminal_marker f _ h
      · exact decideWalletAfter408_no_retry_of_terminal_marker f _ h
    | bound =>
      unfold decide
      simp only [hSrc, decideWallet]
      split; · rfl
      split
      · split; · rfl
        split; · rfl
        split
        · split; · rfl
          split <;> rfl
        · exact decideWalletAfter408_no_retry_of_terminal_marker f _ h
      · exact decideWalletAfter408_no_retry_of_terminal_marker f _ h
  · intro hExp
    have hRes := expiry_only_bound_undisputed f hExp
    rw [hOpp] at hRes
    cases hRes.2.2.2.2.2.2.2.2.2
  · intro hScope
    have hRes := resource_scope_requires_bound_pending f hScope
    rw [hPend] at hRes
    cases hRes.1

private theorem decideWalletAfter408_dup_conflict (f : Facts) (min : Option U64)
    (hDec : f.decode = Decode.object)
    (hCode : f.code = Code.duplicateFlight)
    (hPend : pending f = false) :
    ((decideWalletAfter408 f min).1 = Decision.conflict ∨ (decideWalletAfter408 f min).1 = Decision.mismatch) ∧
    (decideWalletAfter408 f min).2 = false := by
  unfold decideWalletAfter408
  split
  · exact ⟨Or.inr rfl, rfl⟩
  · simp [hDec, hCode, hPend, dupFlightOr202Conflict]

theorem duplicate_flight_nonpending_conflict (f : Facts)
    (hSrc : f.source = Source.submit ∨ f.source = Source.bound)
    (hDec : f.decode = Decode.object)
    (hCode : f.code = Code.duplicateFlight)
    (hPend : pending f = false) :
    ((decide f).decision = Decision.conflict ∨ (decide f).decision = Decision.mismatch) ∧
    (decide f).usable = false := by
  have hOpp : expiryOpposes f = true := by simp [expiryOpposes, hCode]
  unfold decide
  rcases hSrc with hs | hs <;> (
    simp only [hs, decideWallet]
    split
    · exact ⟨Or.inr rfl, rfl⟩
    · split
      · split
        · exact ⟨Or.inl rfl, rfl⟩
        · split
          · rename_i hNotObj
            simp [hDec] at hNotObj
          · split
            · simp [hOpp]
            · exact decideWalletAfter408_dup_conflict f _ hDec hCode hPend
      · exact decideWalletAfter408_dup_conflict f _ hDec hCode hPend)

private theorem decideWalletTerminal_reject_strict (f : Facts)
    (h : (decideWalletTerminal f).1 = Decision.reject) :
    isRejectedCompatibleStatus f.status = true ∧
    isAbsentOrNo f.processed = true ∧
    f.checkpoint ≠ Flag.yes ∧
    f.window ≠ Flag.yes ∧
    f.halted ≠ Flag.yes ∧
    f.nonce = none := by
  unfold decideWalletTerminal at h
  split at h
  · rename_i hRej
    split at h
    · cases h
    · rename_i hClean
      simp only [Bool.and_eq_true] at hRej
      have hNm := hRej.1
      unfold nonMineEligible at hNm
      simp only [Bool.and_eq_true, bne_iff_ne] at hNm
      simp only [Bool.or_eq_true, Bool.not_eq_true', beq_iff_eq, not_or, Bool.not_eq_false, Bool.not_eq_true] at hClean
      have hNone : f.nonce = none := by
        cases hN : f.nonce with
        | none => rfl
        | some v => simp [hN] at hClean
      exact ⟨hClean.2, hNm.1.1.1.2, hNm.1.1.2, hNm.1.2, hClean.1.2, hNone⟩
  · split at h
    · split at h
      · cases h
      · split at h <;> cases h
    · rcases decideWalletSuccess_range f with hs | hs | hs <;> rw [hs] at h <;> cases h

private theorem decideWalletTerminal_processed_strict (f : Facts)
    (h : (decideWalletTerminal f).1 = Decision.processed ∨ (decideWalletTerminal f).1 = Decision.processedUncertain) :
    isRejectedCompatibleStatus f.status = true ∧
    isAbsentOrNo f.processed = true ∧
    f.checkpoint ≠ Flag.yes ∧
    f.window ≠ Flag.yes ∧
    f.halted ≠ Flag.yes := by
  unfold decideWalletTerminal at h
  split at h
  · split at h <;> (rcases h with h | h <;> cases h)
  · split at h
    · rename_i hProc
      split at h
      · rcases h with h | h <;> cases h
      · rename_i hClean
        simp only [Bool.and_eq_true] at hProc
        have hNm := hProc.1.1.1.1
        unfold nonMineEligible at hNm
        simp only [Bool.and_eq_true, bne_iff_ne] at hNm
        simp only [Bool.or_eq_true, Bool.not_eq_true', beq_iff_eq, not_or, Bool.not_eq_false] at hClean
        exact ⟨hClean.2, hNm.1.1.1.2, hNm.1.1.2, hNm.1.2, hClean.1⟩
    · rcases decideWalletSuccess_range f with hs | hs | hs <;> (rcases h with h | h <;> rw [hs] at h <;> cases h)

private theorem decideWalletAfter408_reject_strict (f : Facts) (min : Option U64)
    (h : (decideWalletAfter408 f min).1 = Decision.reject) :
    isRejectedCompatibleStatus f.status = true ∧
    isAbsentOrNo f.processed = true ∧
    f.checkpoint ≠ Flag.yes ∧
    f.window ≠ Flag.yes ∧
    f.halted ≠ Flag.yes ∧
    f.nonce = none := by
  unfold decideWalletAfter408 at h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  split at h; · split at h <;> cases h
  split at h; · split at h <;> cases h
  split at h; · cases h
  split at h; · split at h <;> cases h
  split at h; · cases h
  split at h; · cases h
  exact decideWalletTerminal_reject_strict f h

private theorem decideWalletAfter408_processed_strict (f : Facts) (min : Option U64)
    (h : (decideWalletAfter408 f min).1 = Decision.processed ∨ (decideWalletAfter408 f min).1 = Decision.processedUncertain) :
    isRejectedCompatibleStatus f.status = true ∧
    isAbsentOrNo f.processed = true ∧
    f.checkpoint ≠ Flag.yes ∧
    f.window ≠ Flag.yes ∧
    f.halted ≠ Flag.yes := by
  unfold decideWalletAfter408 at h
  split at h; · rcases h with h | h <;> cases h
  split at h; · rcases h with h | h <;> cases h
  split at h; · rcases h with h | h <;> cases h
  split at h; · rcases h with h | h <;> cases h
  split at h; · split at h <;> (rcases h with h | h <;> cases h)
  split at h; · split at h <;> (rcases h with h | h <;> cases h)
  split at h; · rcases h with h | h <;> cases h
  split at h; · split at h <;> (rcases h with h | h <;> cases h)
  split at h; · rcases h with h | h <;> cases h
  split at h; · rcases h with h | h <;> cases h
  exact decideWalletTerminal_processed_strict f h

theorem terminal_rejection_strict (f : Facts) :
    ((decide f).decision = Decision.reject →
      isRejectedCompatibleStatus f.status = true ∧
      isAbsentOrNo f.processed = true ∧
      f.checkpoint ≠ Flag.yes ∧
      f.window ≠ Flag.yes ∧
      f.halted ≠ Flag.yes ∧
      f.nonce = none) ∧
    (((decide f).decision = Decision.processed ∨ (decide f).decision = Decision.processedUncertain) →
      isRejectedCompatibleStatus f.status = true ∧
      isAbsentOrNo f.processed = true ∧
      f.checkpoint ≠ Flag.yes ∧
      f.window ≠ Flag.yes ∧
      f.halted ≠ Flag.yes) := by
  refine ⟨?_, ?_⟩
  · intro h
    unfold decide at h
    cases hSrc : f.source with
    | receipt =>
      simp only [hSrc, decideReceipt] at h
      repeat (first | split at h | cases h)
    | registration =>
      simp only [hSrc, decideRegistration] at h
      repeat (first | split at h | cases h)
    | submit =>
      simp only [hSrc, decideWallet] at h
      split at h; · cases h
      split at h
      · split at h; · cases h
        split at h; · cases h
        split at h
        · split at h; · cases h
          split at h <;> cases h
        · exact decideWalletAfter408_reject_strict f _ h
      · exact decideWalletAfter408_reject_strict f _ h
    | bound =>
      simp only [hSrc, decideWallet] at h
      split at h; · cases h
      split at h
      · split at h; · cases h
        split at h; · cases h
        split at h
        · split at h; · cases h
          split at h <;> cases h
        · exact decideWalletAfter408_reject_strict f _ h
      · exact decideWalletAfter408_reject_strict f _ h
  · intro h
    unfold decide at h
    cases hSrc : f.source with
    | receipt =>
      simp only [hSrc, decideReceipt] at h
      rcases h with h | h <;> repeat (first | split at h | cases h)
    | registration =>
      simp only [hSrc, decideRegistration] at h
      rcases h with h | h <;> repeat (first | split at h | cases h)
    | submit =>
      simp only [hSrc, decideWallet] at h
      split at h; · rcases h with h | h <;> cases h
      split at h
      · split at h; · rcases h with h | h <;> cases h
        split at h; · rcases h with h | h <;> cases h
        split at h
        · split at h; · rcases h with h | h <;> cases h
          split at h <;> (rcases h with h | h <;> cases h)
        · exact decideWalletAfter408_processed_strict f _ h
      · exact decideWalletAfter408_processed_strict f _ h
    | bound =>
      simp only [hSrc, decideWallet] at h
      split at h; · rcases h with h | h <;> cases h
      split at h
      · split at h; · rcases h with h | h <;> cases h
        split at h; · rcases h with h | h <;> cases h
        split at h
        · split at h; · rcases h with h | h <;> cases h
          split at h <;> (rcases h with h | h <;> cases h)
        · exact decideWalletAfter408_processed_strict f _ h
      · exact decideWalletAfter408_processed_strict f _ h

end Agmi.Outcome
