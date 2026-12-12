namespace Agmi.Reconciliation

abbrev U64 := Fin (2 ^ 64)
abbrev U16 := Fin (2 ^ 16)
abbrev U8 := Fin 256
abbrev I64 := Fin (2 ^ 64)

def i64Bias : Nat := 2 ^ 63
def i64Max : Int := (2 ^ 63 : Int) - 1
def i64Min : Int := -(2 ^ 63 : Int)

def i64ToInt (x : I64) : Int :=
  (x.val : Int) - (i64Bias : Int)

def intToI64Sat (z : Int) : I64 :=
  if z ≥ i64Max then
    ⟨2 ^ 64 - 1, by decide⟩
  else if z ≤ i64Min then
    ⟨0, by decide⟩
  else
    let n : Nat := (z + (i64Bias : Int)).toNat
    if h : n < 2 ^ 64 then ⟨n, h⟩ else ⟨2 ^ 64 - 1, by decide⟩

def u64Max : Nat := 2 ^ 64 - 1

def u64SatAdd (a b : U64) : U64 :=
  if h : a.val + b.val < 2 ^ 64 then
    ⟨a.val + b.val, h⟩
  else
    ⟨u64Max, by decide⟩

def i64SatAdd (a b : I64) : I64 :=
  intToI64Sat (i64ToInt a + i64ToInt b)

def i64SatSub (a b : I64) : I64 :=
  intToI64Sat (i64ToInt a - i64ToInt b)

inductive Streak where
  | zero
  | one
  | two
  deriving DecidableEq, Repr

def streakVal : Streak → Nat
  | Streak.zero => 0
  | Streak.one => 1
  | Streak.two => 2

inductive Response where
  | missing404
  | other404
  | server5xx
  | transport
  | other
  deriving DecidableEq, Repr

structure Observation where
  response : Response
  complete : Bool
  cancelled : Bool
  deriving DecidableEq, Repr

structure Job where
  pendingJob : Bool
  noTx : Bool
  revisionMatch : Bool
  authorityMatch : Bool
  trustedClock : Bool
  currentEvidence : Bool
  historical : Bool
  nonblocking : Bool
  openCapacity : Bool
  inFlight : Bool
  activeSequence : Bool
  obsPreserves : Bool
  readPreserves : Bool
  streak : Streak
  boundSince : Option I64
  first : I64
  lastResult : I64
  started : I64
  now : I64
  lastJobOk : Option I64
  lastOriginOk : Option I64
  jitter : U16
  deriving DecidableEq, Repr

inductive Decay where
  | ordinary
  | paced (cadence : I64) (dueAt : I64)
  | retired
  deriving DecidableEq, Repr

structure Settlement where
  confirmed : Bool
  tx : Bool
  epoch : Option U64
  latest : Option U64
  updated : I64
  now : I64
  deriving DecidableEq, Repr

structure PollingView where
  certaintyUnchanged : Bool
  autoEligible : Bool
  decay : Decay
  deriving DecidableEq, Repr

inductive Target where
  | none
  | pending
  | prepared
  deriving DecidableEq, Repr

inductive Page where
  | none
  | found
  | completeAbsent
  | partialPage
  | invalid
  deriving DecidableEq, Repr

inductive JudgeAction where
  | idle
  | consume
  | confirmAbsent
  | pace
  | refresh
  deriving DecidableEq, Repr

structure Dispatch where
  authority : Bool
  account : Bool
  lane : Bool
  generation : Bool
  revision : Bool
  workCurrent : Bool
  enabled : Bool
  permit : Bool
  deadline : Bool
  cadence : Bool
  floor : Bool
  capacity : Bool
  risk : Bool
  committed : Bool
  witness : Bool
  deriving DecidableEq, Repr

def streak (before : Streak) (o : Observation) : Streak :=
  if o.complete && !o.cancelled && o.response == Response.missing404 then
    match before with
    | Streak.zero => Streak.one
    | Streak.one | Streak.two => Streak.two
  else if before == Streak.two && (o.cancelled || o.response == Response.server5xx || o.response == Response.transport) then
    Streak.two
  else
    Streak.zero

def decayEligible (j : Job) : Bool :=
  j.pendingJob && j.noTx && j.revisionMatch && j.authorityMatch &&
  j.trustedClock && j.currentEvidence && j.historical && j.nonblocking &&
  j.openCapacity && !j.inFlight && !j.activeSequence &&
  j.obsPreserves && j.readPreserves && (j.streak == Streak.two)

def recentOriginOk (now : Int) (lastOriginOk : Option I64) : Bool :=
  match lastOriginOk with
  | none => false
  | some ok =>
    let okInt := i64ToInt ok
    decide (0 ≤ okInt ∧ okInt ≤ now ∧ now - okInt ≤ 86400)

def jobNotRecentlyOk (now : Int) (lastJobOk : Option I64) : Bool :=
  match lastJobOk with
  | none => true
  | some ok =>
    let okInt := i64ToInt ok
    decide (0 ≤ okInt ∧ okInt ≤ now ∧ now - okInt ≥ 7 * 86400)

def decay (j : Job) : Decay :=
  if !decayEligible j then
    Decay.ordinary
  else
    let since := i64ToInt (j.boundSince.getD j.first)
    let first := i64ToInt j.first
    let lastResult := i64ToInt j.lastResult
    let started := i64ToInt j.started
    let now := i64ToInt j.now
    if decide (since < 0 ∨ since > now ∨ first < since ∨ first > now ∨
        lastResult < 0 ∨ lastResult > now ∨ started < 0 ∨ started > now) then
      Decay.ordinary
    else
      let age := now - since
      if decide (age < 86400) then
        Decay.ordinary
      else if decide (age ≥ 14 * 86400) && recentOriginOk now j.lastOriginOk && jobNotRecentlyOk now j.lastJobOk then
        Decay.retired
      else
        let cadenceInt : Int := if decide (age ≥ 7 * 86400) then 86400 else 21600
        let cadence := intToI64Sat cadenceInt
        let jitter := intToI64Sat (min j.jitter.val 300 : Nat)
        let dueAt := i64SatAdd (i64SatAdd j.started cadence) jitter
        Decay.paced cadence dueAt

def closed (s : Settlement) : Bool :=
  if !(s.confirmed && s.tx) then
    false
  else
    match s.epoch, s.latest with
    | some ep, some latest =>
      decide (latest.val ≥ (u64SatAdd ep ⟨4, by decide⟩).val ∧
        i64ToInt (i64SatSub s.now s.updated) ≥ 21600)
    | _, _ => false

def projectJob (j : Job) : PollingView :=
  let d := decay j
  { certaintyUnchanged := true
    autoEligible := match d with
      | Decay.retired => false
      | Decay.ordinary | Decay.paced _ _ => j.pendingJob && j.noTx && !j.inFlight
    decay := d }

def projectSettlement (s : Settlement) : PollingView :=
  { certaintyUnchanged := true
    autoEligible := s.confirmed && s.tx && !(closed s)
    decay := Decay.ordinary }

def childDepth (depth : U8) (complete cycle : Bool) : Option U8 :=
  if h : complete = true ∧ cycle = false ∧ depth.val < 64 then
    some ⟨depth.val + 1, by omega⟩
  else
    none

def judge (target : Target) (page : Page) (current due : Bool) : JudgeAction :=
  match target with
  | Target.none =>
    if due then JudgeAction.refresh else JudgeAction.idle
  | Target.pending | Target.prepared =>
    if current then
      match page with
      | Page.found => JudgeAction.consume
      | Page.completeAbsent => JudgeAction.confirmAbsent
      | Page.partialPage | Page.invalid =>
        if due then JudgeAction.refresh else JudgeAction.pace
      | Page.none =>
        if due then JudgeAction.refresh else JudgeAction.idle
    else if due then
      JudgeAction.refresh
    else
      JudgeAction.idle

def eligibleDispatch (d : Dispatch) : Bool :=
  d.authority && d.account && d.lane && d.generation && d.revision &&
  d.workCurrent && d.enabled && d.permit && d.deadline && d.cadence &&
  d.floor && d.capacity && d.risk

def send (d : Dispatch) : Bool :=
  eligibleDispatch d && d.committed && d.witness

private theorem i64ToInt_intToI64Sat (z : Int) :
    i64ToInt (intToI64Sat z) =
      if z ≥ i64Max then i64Max
      else if z ≤ i64Min then i64Min
      else z := by
  unfold intToI64Sat i64ToInt i64Max i64Min i64Bias
  split
  · decide
  · split
    · decide
    · dsimp only
      split
      · simp only; omega
      · omega

private theorem i64SatAdd_mono {a1 a2 b1 b2 : I64}
    (ha : i64ToInt a1 ≤ i64ToInt a2) (hb : i64ToInt b1 ≤ i64ToInt b2) :
    i64ToInt (i64SatAdd a1 b1) ≤ i64ToInt (i64SatAdd a2 b2) := by
  unfold i64SatAdd
  rw [i64ToInt_intToI64Sat, i64ToInt_intToI64Sat]
  unfold i64Max i64Min at *
  split <;> split <;> (try split) <;> (try split) <;> omega

private theorem i64SatAdd_ge_left (a b : I64) (hb : i64ToInt b ≥ 0) :
    i64ToInt (i64SatAdd a b) ≥ i64ToInt a := by
  have haLo : i64ToInt a ≥ i64Min := by
    unfold i64ToInt i64Min i64Bias; omega
  have haHi : i64ToInt a ≤ i64Max := by
    unfold i64ToInt i64Max i64Bias; have := a.isLt; omega
  unfold i64SatAdd
  rw [i64ToInt_intToI64Sat]
  split
  · omega
  · split
    · omega
    · omega

theorem streak_bounded (before : Streak) (o : Observation) :
    streakVal (streak before o) ≤ 2 := by
  cases before <;> cases o with
  | mk resp comp canc =>
    cases resp <;> cases comp <;> cases canc <;> decide

theorem complete_404_advances (before : Streak) (o : Observation)
    (hComplete : o.complete = true) (hNotCanc : o.cancelled = false)
    (hResp : o.response = Response.missing404) :
    (before = Streak.zero → streak before o = Streak.one) ∧
    (before = Streak.one → streak before o = Streak.two) ∧
    (before = Streak.two → streak before o = Streak.two) := by
  cases o with
  | mk resp comp canc =>
    simp at hComplete hNotCanc hResp
    subst hComplete; subst hNotCanc; subst hResp
    cases before <;> decide

theorem transient_preserves_only_two (before : Streak) (o : Observation)
    (hTrans : o.cancelled = true ∨ o.response = Response.server5xx ∨ o.response = Response.transport) :
    (before = Streak.two → streak before o = Streak.two) ∧
    (before ≠ Streak.two → streak before o = Streak.zero) := by
  cases before <;> cases o with
  | mk resp comp canc =>
    simp at hTrans
    rcases hTrans with hC | h5 | hT
    · subst hC; cases resp <;> cases comp <;> decide
    · subst h5; cases comp <;> cases canc <;> decide
    · subst hT; cases comp <;> cases canc <;> decide

theorem other_resets (before : Streak) (o : Observation)
    (hNot404 : o.complete = false ∨ o.response ≠ Response.missing404)
    (hNotCanc : o.cancelled = false)
    (hNot5xx : o.response ≠ Response.server5xx)
    (hNotTransport : o.response ≠ Response.transport) :
    streak before o = Streak.zero := by
  cases before <;> cases o with
  | mk resp comp canc =>
    simp at hNot404 hNotCanc hNot5xx hNotTransport
    subst hNotCanc
    cases resp <;> cases comp <;> simp_all [streak]

theorem retirement_requires_provenance_age_and_relevance (j : Job)
    (hRet : decay j = Decay.retired) :
    j.pendingJob = true ∧ j.noTx = true ∧ j.revisionMatch = true ∧
    j.authorityMatch = true ∧ j.trustedClock = true ∧ j.currentEvidence = true ∧
    j.historical = true ∧ j.nonblocking = true ∧ j.openCapacity = true ∧
    j.inFlight = false ∧ j.activeSequence = false ∧ j.obsPreserves = true ∧
    j.readPreserves = true ∧ j.streak = Streak.two ∧
    (0 ≤ i64ToInt (j.boundSince.getD j.first) ∧
      i64ToInt (j.boundSince.getD j.first) ≤ i64ToInt j.now ∧
      i64ToInt j.now - i64ToInt (j.boundSince.getD j.first) ≥ 14 * 86400) ∧
    (∃ ok, j.lastOriginOk = some ok ∧ 0 ≤ i64ToInt ok ∧
      i64ToInt ok ≤ i64ToInt j.now ∧ i64ToInt j.now - i64ToInt ok ≤ 86400) ∧
    (∀ ok, j.lastJobOk = some ok → 0 ≤ i64ToInt ok ∧
      i64ToInt ok ≤ i64ToInt j.now ∧ i64ToInt j.now - i64ToInt ok ≥ 7 * 86400) := by
  unfold decay at hRet
  dsimp only at hRet
  split at hRet
  · cases hRet
  · rename_i hElig
    simp only [Bool.not_eq_true', Bool.not_eq_false] at hElig
    split at hRet
    · cases hRet
    · rename_i hTimes
      simp only [decide_eq_true_eq] at hTimes
      split at hRet
      · cases hRet
      · split at hRet
        · rename_i hRetCond
          simp only [Bool.and_eq_true, decide_eq_true_eq] at hRetCond
          unfold decayEligible at hElig
          simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hElig
          rcases hElig with ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩, h8⟩, h9⟩, h10⟩, h11⟩, h12⟩, h13⟩, h14⟩
          have hOrig : ∃ ok, j.lastOriginOk = some ok ∧ 0 ≤ i64ToInt ok ∧
              i64ToInt ok ≤ i64ToInt j.now ∧ i64ToInt j.now - i64ToInt ok ≤ 86400 := by
            have ho := hRetCond.1.2
            unfold recentOriginOk at ho
            cases hlo : j.lastOriginOk with
            | none => rw [hlo] at ho; cases ho
            | some ok =>
              rw [hlo] at ho
              simp only [decide_eq_true_eq] at ho
              exact ⟨ok, rfl, ho.1, ho.2.1, ho.2.2⟩
          have hJobOk : ∀ ok, j.lastJobOk = some ok → 0 ≤ i64ToInt ok ∧
              i64ToInt ok ≤ i64ToInt j.now ∧ i64ToInt j.now - i64ToInt ok ≥ 7 * 86400 := by
            intro ok hlj
            have hj := hRetCond.2
            unfold jobNotRecentlyOk at hj
            rw [hlj] at hj
            simp only [decide_eq_true_eq] at hj
            exact hj
          refine ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, ?_, hOrig, hJobOk⟩
          omega
        · cases hRet

theorem blocking_never_decays (j : Job)
    (hBlock : j.nonblocking = false ∨ j.openCapacity = false ∨
      j.historical = false ∨ j.currentEvidence = false) :
    decay j = Decay.ordinary := by
  have hFalse : decayEligible j = false := by
    unfold decayEligible
    rcases hBlock with h | h | h | h <;> simp [h]
  unfold decay
  simp [hFalse]

theorem retirement_no_replay_or_certainty_change (j : Job)
    (hRet : decay j = Decay.retired) :
    (projectJob j).certaintyUnchanged = true ∧
    (projectJob j).autoEligible = false ∧
    (projectJob j).decay = Decay.retired ∧
    j.pendingJob = true ∧ j.noTx = true ∧ j.inFlight = false ∧ j.activeSequence = false := by
  have h := retirement_requires_provenance_age_and_relevance j hRet
  unfold projectJob
  rw [hRet]
  exact ⟨rfl, rfl, rfl, h.1, h.2.1, h.2.2.2.2.2.2.2.2.2.1, h.2.2.2.2.2.2.2.2.2.2.1⟩

theorem closed_not_automatic (s : Settlement) :
    closed s = true →
      (projectSettlement s).certaintyUnchanged = true ∧
      (projectSettlement s).autoEligible = false ∧
      s.confirmed = true ∧ s.tx = true ∧
      (∃ ep latest, s.epoch = some ep ∧ s.latest = some latest ∧
        latest.val ≥ (u64SatAdd ep ⟨4, by decide⟩).val) ∧
      i64ToInt (i64SatSub s.now s.updated) ≥ 21600 := by
  intro h
  have hView : (projectSettlement s).certaintyUnchanged = true ∧
      (projectSettlement s).autoEligible = false := by
    unfold projectSettlement
    simp [h]
  unfold closed at h
  split at h
  · cases h
  · rename_i hCT
    simp only [Bool.not_eq_true', Bool.not_eq_false, Bool.and_eq_true] at hCT
    cases hEp : s.epoch with
    | none => simp [hEp] at h
    | some ep =>
      cases hLat : s.latest with
      | none => simp [hEp, hLat] at h
      | some latest =>
        simp only [hEp, hLat, decide_eq_true_eq] at h
        exact ⟨hView.1, hView.2, hCT.1, hCT.2, ⟨ep, latest, rfl, rfl, h.1⟩, h.2⟩

theorem cadence_floor_monotone (j : Job) (now2 : I64) (c1 d1 c2 d2 : I64)
    (hMono : i64ToInt now2 ≥ i64ToInt j.now)
    (h1 : decay j = Decay.paced c1 d1)
    (h2 : decay { j with now := now2 } = Decay.paced c2 d2) :
    i64ToInt c1 ≤ i64ToInt c2 ∧ i64ToInt d1 ≤ i64ToInt d2 ∧
    (i64ToInt c1 = 21600 ∨ i64ToInt c1 = 86400) ∧
    i64ToInt d1 ≥ i64ToInt (i64SatAdd j.started c1) := by
  unfold decay at h1
  dsimp only at h1
  split at h1
  · cases h1
  · split at h1
    · cases h1
    · split at h1
      · cases h1
      · split at h1
        · cases h1
        · injection h1 with hc1 hd1
          unfold decay at h2
          dsimp only at h2
          split at h2
          · cases h2
          · split at h2
            · cases h2
            · split at h2
              · cases h2
              · split at h2
                · cases h2
                · injection h2 with hc2 hd2
                  subst hc1; subst hd1; subst hc2; subst hd2
                  have hJitGe : i64ToInt (intToI64Sat (min j.jitter.val 300 : Nat)) ≥ 0 := by
                    rw [i64ToInt_intToI64Sat]
                    unfold i64Max i64Min
                    split <;> (try split) <;> omega
                  have hC1Val : i64ToInt (intToI64Sat (if decide (i64ToInt j.now - i64ToInt (j.boundSince.getD j.first) ≥ 7 * 86400) then 86400 else 21600)) =
                      if decide (i64ToInt j.now - i64ToInt (j.boundSince.getD j.first) ≥ 7 * 86400) then 86400 else 21600 := by
                    split <;> (rw [i64ToInt_intToI64Sat]; decide)
                  have hC2Val : i64ToInt (intToI64Sat (if decide (i64ToInt now2 - i64ToInt (j.boundSince.getD j.first) ≥ 7 * 86400) then 86400 else 21600)) =
                      if decide (i64ToInt now2 - i64ToInt (j.boundSince.getD j.first) ≥ 7 * 86400) then 86400 else 21600 := by
                    split <;> (rw [i64ToInt_intToI64Sat]; decide)
                  have hCLe : i64ToInt (intToI64Sat (if decide (i64ToInt j.now - i64ToInt (j.boundSince.getD j.first) ≥ 7 * 86400) then 86400 else 21600)) ≤
                      i64ToInt (intToI64Sat (if decide (i64ToInt now2 - i64ToInt (j.boundSince.getD j.first) ≥ 7 * 86400) then 86400 else 21600)) := by
                    rw [hC1Val, hC2Val]
                    split <;> split <;> simp_all <;> omega
                  have hDLe : i64ToInt (i64SatAdd (i64SatAdd j.started (intToI64Sat (if decide (i64ToInt j.now - i64ToInt (j.boundSince.getD j.first) ≥ 7 * 86400) then 86400 else 21600))) (intToI64Sat (min j.jitter.val 300 : Nat))) ≤
                      i64ToInt (i64SatAdd (i64SatAdd j.started (intToI64Sat (if decide (i64ToInt now2 - i64ToInt (j.boundSince.getD j.first) ≥ 7 * 86400) then 86400 else 21600))) (intToI64Sat (min j.jitter.val 300 : Nat))) := by
                    apply i64SatAdd_mono
                    · exact i64SatAdd_mono (Int.le_refl _) hCLe
                    · exact Int.le_refl _
                  have hC1Or : i64ToInt (intToI64Sat (if decide (i64ToInt j.now - i64ToInt (j.boundSince.getD j.first) ≥ 7 * 86400) then 86400 else 21600)) = 21600 ∨
                      i64ToInt (intToI64Sat (if decide (i64ToInt j.now - i64ToInt (j.boundSince.getD j.first) ≥ 7 * 86400) then 86400 else 21600)) = 86400 := by
                    rw [hC1Val]; split <;> simp
                  have hFloor : i64ToInt (i64SatAdd (i64SatAdd j.started (intToI64Sat (if decide (i64ToInt j.now - i64ToInt (j.boundSince.getD j.first) ≥ 7 * 86400) then 86400 else 21600))) (intToI64Sat (min j.jitter.val 300 : Nat))) ≥
                      i64ToInt (i64SatAdd j.started (intToI64Sat (if decide (i64ToInt j.now - i64ToInt (j.boundSince.getD j.first) ≥ 7 * 86400) then 86400 else 21600))) :=
                    i64SatAdd_ge_left _ _ hJitGe
                  exact ⟨hCLe, hDLe, hC1Or, hFloor⟩

theorem child_depth_bounded (depth : U8) (complete cycle : Bool) :
    (∀ next, childDepth depth complete cycle = some next →
      complete = true ∧ cycle = false ∧ depth.val < 64 ∧ next.val = depth.val + 1 ∧ next.val ≤ 64) ∧
    ((complete = false ∨ cycle = true ∨ depth.val ≥ 64) →
      childDepth depth complete cycle = none) := by
  refine ⟨?_, ?_⟩
  · intro next h
    unfold childDepth at h
    split at h
    · rename_i hCond
      injection h with hEq
      subst hEq
      exact ⟨hCond.1, hCond.2.1, hCond.2.2, rfl, Nat.succ_le_of_lt hCond.2.2⟩
    · cases h
  · intro hBad
    unfold childDepth
    split
    · rename_i hCond
      rcases hBad with hF | hT | hGe
      · rw [hF] at hCond; cases hCond.1
      · rw [hT] at hCond; cases hCond.2.1
      · omega
    · rfl

theorem complete_target_before_refresh
    (target : Target) (page : Page) (due : Bool)
    (hTargeted : target ≠ Target.none) :
    (page = Page.found → judge target page true due = JudgeAction.consume) ∧
    (page = Page.completeAbsent → judge target page true due = JudgeAction.confirmAbsent) := by
  cases target with
  | none => exact False.elim (hTargeted rfl)
  | pending =>
    refine ⟨fun h => by subst h; rfl, fun h => by subst h; rfl⟩
  | prepared =>
    refine ⟨fun h => by subst h; rfl, fun h => by subst h; rfl⟩

theorem partial_never_absent
    (target : Target) (page : Page) (current due : Bool)
    (hPartial : page = Page.partialPage ∨ page = Page.invalid) :
    judge target page current due ≠ JudgeAction.confirmAbsent := by
  rcases hPartial with rfl | rfl <;>
    cases target <;> cases current <;> cases due <;> decide

theorem dispatch_requires_all_live_fences (d : Dispatch) :
    eligibleDispatch d = true ↔
      (d.authority = true ∧ d.account = true ∧ d.lane = true ∧ d.generation = true ∧
       d.revision = true ∧ d.workCurrent = true ∧ d.enabled = true ∧ d.permit = true ∧
       d.deadline = true ∧ d.cadence = true ∧ d.floor = true ∧ d.capacity = true ∧
       d.risk = true) := by
  unfold eligibleDispatch
  simp only [Bool.and_eq_true, and_assoc]

theorem send_requires_commit_and_witness (d : Dispatch) :
    send d = true ↔ (eligibleDispatch d = true ∧ d.committed = true ∧ d.witness = true) := by
  unfold send
  simp only [Bool.and_eq_true, and_assoc]

end Agmi.Reconciliation
