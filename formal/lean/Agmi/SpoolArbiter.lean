namespace Agmi.SpoolArbiter

abbrev U64 := Fin (2 ^ 64)
abbrev U8 := Fin 256

inductive Publication where
  | absent
  | indexOnly
  | visibleUncertain
  | visibleDurable
  | retired
  deriving DecidableEq, Repr

inductive Arbiter where
  | missing
  | void
  | claim
  | corrupt
  | unreadable
  deriving DecidableEq, Repr

inductive ClaimBinding where
  | matching
  | foreign
  | unknown
  deriving DecidableEq, Repr

inductive Waiter where
  | alive
  | dead
  | unknown
  deriving DecidableEq, Repr

inductive ResponseObs where
  | missing
  | boundOnTime
  | boundLate
  | malformed
  | unbound
  | unreadable
  deriving DecidableEq, Repr

inductive Terminal where
  | none
  | done
  | late
  | void
  | abandoned
  | corrupt
  deriving DecidableEq, Repr

inductive ReplayRelation where
  | identical
  | different
  | unknown
  deriving DecidableEq, Repr

inductive TimeBand where
  | claimable
  | pastClaimCutoff
  | expired
  deriving DecidableEq, Repr

inductive TimeoutPolicy where
  | free
  | hold
  deriving DecidableEq, Repr

inductive IoOutcome where
  | durable
  | notCreated
  | visibleUncertain
  | alreadyExists
  | failedUnknown
  deriving DecidableEq, Repr

inductive CleanupPhase where
  | live
  | tombstoneDurable
  | liveEntriesRemoved
  | dependenciesRemoved
  | dependenciesSynced
  | tombstoneRemoved
  deriving DecidableEq, Repr

inductive CleanupOutcome where
  | unlinked
  | alreadyAbsent
  | synced
  | failed
  | uncertain
  deriving DecidableEq, Repr

structure Observation where
  publication : Publication
  arbiter : Arbiter
  binding : ClaimBinding
  waiter : Waiter
  response : ResponseObs
  terminal : Terminal
  replay : ReplayRelation
  time : TimeBand
  policy : TimeoutPolicy
  rootMatches : Bool
  requestMatches : Bool
  indexReadable : Bool
  deriving DecidableEq, Repr

inductive PublishAction where
  | notStarted
  | «await»
  | unknown
  deriving DecidableEq, Repr

inductive ClaimAction where
  | publish
  | confirmOwner
  | tooLate
  | gone
  | lost
  | conflict
  | fault
  deriving DecidableEq, Repr

inductive WithdrawAction where
  | provenVoid
  | claimedOrUncertain
  | fault
  deriving DecidableEq, Repr

inductive CollectAction where
  | wait
  | recordDone
  | recordLate
  | rejectUnknown
  deriving DecidableEq, Repr

inductive ReplayAction where
  | acknowledge
  | conflict
  | void
  | fault
  | publish
  deriving DecidableEq, Repr

inductive RecoveryAction where
  | retain
  | voidDead
  | terminalizeLate
  | abandonExpired
  | quarantine
  | refuse
  deriving DecidableEq, Repr

inductive CleanupAction where
  | advance (next : CleanupPhase)
  | retrySamePhase
  | stopUncertain
  deriving DecidableEq, Repr

def timeBand (now cutoff expires minClaim monotonicRemaining : U64) : TimeBand :=
  let wallRemaining := expires.val - now.val
  if wallRemaining = 0 ∨ monotonicRemaining = 0 then .expired
  else if now ≥ cutoff ∨ wallRemaining < minClaim.val ∨ monotonicRemaining ≤ minClaim then
    .pastClaimCutoff
  else .claimable

def identified (o : Observation) : Bool :=
  o.rootMatches && o.requestMatches && o.indexReadable

def faulty (o : Observation) : Bool :=
  decide (identified o = false ∨ o.arbiter = .corrupt ∨ o.arbiter = .unreadable ∨
    o.terminal = .corrupt ∨ o.response = .malformed ∨ o.response = .unbound ∨
    o.response = .unreadable)

def live (o : Observation) : Bool :=
  decide (o.publication = .visibleDurable ∧ o.terminal = .none)

def classifyPublish (outcome : IoOutcome) : PublishAction :=
  match outcome with
  | .notCreated => .notStarted
  | .durable => .await
  | _ => .unknown

def claimAction (o : Observation) : ClaimAction :=
  if faulty o ∨ o.binding = .unknown then .fault
  else if live o = false ∨ o.arbiter = .void then .gone
  else if o.arbiter = .claim then
    if o.binding = .matching then .confirmOwner else .lost
  else if o.binding = .foreign ∨ o.response ≠ .missing then .conflict
  else if o.waiter ≠ .alive then .gone
  else if o.time ≠ .claimable then .tooLate
  else .publish

def withdrawAction (o : Observation) (publishResult : IoOutcome) : WithdrawAction :=
  if faulty o ∨ live o = false then .fault
  else if o.arbiter = .claim ∨ o.response ≠ .missing ∨ publishResult ≠ .durable then
    .claimedOrUncertain
  else .provenVoid

def collectAction (o : Observation) : CollectAction :=
  if faulty o ∨ live o = false ∨ o.waiter ≠ .alive ∨ o.arbiter = .void ∨
      (o.arbiter = .claim ∧ o.binding ≠ .matching) then .rejectUnknown
  else if o.response = .missing then .wait
  else if o.arbiter ≠ .claim then .rejectUnknown
  else if o.response = .boundOnTime then .recordDone
  else .recordLate

def replayAction (o : Observation) : ReplayAction :=
  if faulty o then .fault
  else if o.terminal = .void ∨ o.terminal = .abandoned ∨ o.arbiter = .void then .void
  else if o.arbiter ≠ .claim ∨ o.binding ≠ .matching then .fault
  else if o.response ≠ .missing ∨ o.terminal ≠ .none then
    match o.replay with
    | .identical => .acknowledge
    | .different => .conflict
    | .unknown => .fault
  else if live o then .publish
  else .void

def recoveryAction (o : Observation) (operatorConfirmed : Bool) : RecoveryAction :=
  if identified o = false ∨ o.terminal = .corrupt ∨ o.arbiter = .unreadable then .quarantine
  else if live o = false ∨ o.waiter ≠ .dead then
    if operatorConfirmed then .refuse else .retain
  else if faulty o then
    if operatorConfirmed ∧ o.time = .expired ∧ (o.arbiter = .claim ∨ o.arbiter = .corrupt) then
      .abandonExpired
    else .quarantine
  else if o.arbiter ≠ .claim then
    if o.response = .missing then .voidDead else .quarantine
  else if o.binding ≠ .matching then .quarantine
  else if o.response ≠ .missing then .terminalizeLate
  else if o.time = .expired ∧ (o.policy = .free ∨ operatorConfirmed) then .abandonExpired
  else if operatorConfirmed then .refuse
  else .retain

def cleanupStep (phase : CleanupPhase) (outcome : CleanupOutcome) : CleanupAction :=
  match phase, outcome with
  | .live, _ | .tombstoneRemoved, _ => .stopUncertain
  | .tombstoneDurable, .unlinked | .tombstoneDurable, .alreadyAbsent => .advance .liveEntriesRemoved
  | .liveEntriesRemoved, .unlinked | .liveEntriesRemoved, .alreadyAbsent => .advance .dependenciesRemoved
  | .dependenciesRemoved, .synced => .advance .dependenciesSynced
  | .dependenciesSynced, .unlinked | .dependenciesSynced, .alreadyAbsent => .advance .tombstoneRemoved
  | _, .failed => .retrySamePhase
  | _, _ => .stopUncertain

structure ProtocolState where
  obs : Observation
  phase : CleanupPhase
  everClaimed : Bool
  everVisible : Bool
  deriving DecidableEq, Repr

inductive Event where
  | publish (outcome : IoOutcome) (occupied capacity : U8)
  | claim (outcome : IoOutcome)
  | withdraw (outcome : IoOutcome)
  | respond
  | collect
  | crash
  | timeout
  | recover (confirmed : Bool)
  | cleanup (outcome : CleanupOutcome)
  deriving DecidableEq, Repr

def terminalFence (o : Observation) : Bool :=
  decide (o.terminal ≠ .none ∨ o.publication = .retired)

def supportedState (s : ProtocolState) : Bool :=
  let o := s.obs
  if !s.everVisible then
    decide (s.everClaimed = false ∧ (o.publication = .absent ∨ o.publication = .indexOnly) ∧
      s.phase = .live ∧ o.terminal = .none ∧ o.arbiter = .missing ∧ o.response = .missing)
  else if s.phase = .dependenciesRemoved ∨ s.phase = .dependenciesSynced ∨ s.phase = .tombstoneRemoved then
    decide (o.publication = .retired ∧ o.arbiter = .missing ∧ o.response = .missing) &&
      (if s.phase = .tombstoneRemoved then decide (o.terminal = .none)
       else match o.terminal with
         | .done | .late => s.everClaimed
         | .void => !s.everClaimed
         | .abandoned => true
         | _ => false)
  else if decide (o.arbiter = .claim) ≠ s.everClaimed then false
  else if s.phase = .live then
    decide ((o.publication = .visibleDurable ∨ o.publication = .visibleUncertain) ∧ o.terminal = .none)
  else
    let publication := if s.phase = .tombstoneDurable then Publication.visibleDurable else .retired
    decide (o.publication = publication) &&
      (match o.terminal with
       | .done => s.everClaimed && decide (o.binding = .matching ∧ o.response = .boundOnTime)
       | .late => s.everClaimed && decide (o.binding = .matching ∧
           (o.response = .boundOnTime ∨ o.response = .boundLate))
       | .void => decide (o.arbiter = .void ∧ o.response = .missing)
       | .abandoned => decide ((o.arbiter = .claim ∨ o.arbiter = .corrupt) ∧
           o.waiter = .dead ∧ o.time = .expired)
       | _ => false)

def notStarted (s : ProtocolState) : Bool :=
  supportedState s && identified s.obs && !s.everClaimed &&
    (!s.everVisible || decide (s.obs.arbiter = .void ∧ s.obs.terminal = .void))

def progressRank (phase : CleanupPhase) : Nat :=
  match phase with
  | .live => 5
  | .tombstoneDurable => 4
  | .liveEntriesRemoved => 3
  | .dependenciesRemoved => 2
  | .dependenciesSynced => 1
  | .tombstoneRemoved => 0

private def terminalize (s : ProtocolState) (t : Terminal) : ProtocolState :=
  let arbiter := if t = .void then Arbiter.void else s.obs.arbiter
  { s with phase := .tombstoneDurable, obs := { s.obs with terminal := t, arbiter := arbiter } }

private def evolve (s : ProtocolState) (event : Event) : ProtocolState :=
  let o := s.obs
  match event with
  | .publish outcome occupied capacity =>
    if s.everVisible = false ∧ occupied < capacity ∧ o.waiter = .alive then
      let publication := match classifyPublish outcome with
        | .notStarted => Publication.indexOnly
        | .await => Publication.visibleDurable
        | .unknown => Publication.visibleUncertain
      { s with obs := { o with publication := publication }, everVisible := decide (publication ≠ .indexOnly) }
    else s
  | .claim outcome =>
    if claimAction o = .publish then
      match outcome with
      | .durable | .visibleUncertain =>
        let binding := if outcome = .visibleUncertain then ClaimBinding.unknown else o.binding
        { s with obs := { o with arbiter := .claim, binding := binding } }
      | .alreadyExists | .failedUnknown => { s with obs := { o with arbiter := .unreadable } }
      | .notCreated => s
    else s
  | .withdraw outcome =>
    if withdrawAction o outcome = .provenVoid then terminalize s .void
    else if live o ∧ o.arbiter = .missing ∧ o.response = .missing ∧
        outcome ≠ .durable ∧ outcome ≠ .notCreated then
      { s with obs := { o with arbiter := .unreadable } }
    else s
  | .respond =>
    if replayAction o = .publish then
      let response := if o.time = .expired then ResponseObs.boundLate else .boundOnTime
      { s with obs := { o with response := response } }
    else s
  | .collect =>
    match collectAction o with
    | .recordDone => terminalize s .done
    | .recordLate => terminalize s .late
    | _ => s
  | .crash => { s with obs := { o with waiter := .dead } }
  | .timeout => { s with obs := { o with time := .expired } }
  | .recover confirmed =>
    match recoveryAction o confirmed with
    | .voidDead => terminalize s .void
    | .terminalizeLate => terminalize s .late
    | .abandonExpired => terminalize s .abandoned
    | _ => s
  | .cleanup outcome =>
    match cleanupStep s.phase outcome with
    | .advance next =>
      let obs := match next with
        | .liveEntriesRemoved => { o with publication := Publication.retired }
        | .dependenciesRemoved => { o with arbiter := Arbiter.missing, response := ResponseObs.missing }
        | .tombstoneRemoved => { o with terminal := Terminal.none }
        | _ => o
      { s with phase := next, obs := obs }
    | _ => s

def stepTransition (s : ProtocolState) (event : Event) : ProtocolState :=
  if supportedState s ∧ identified s.obs then
    let next := evolve s event
    { next with everClaimed := s.everClaimed || decide (next.obs.arbiter = .claim) }
  else s

theorem claim_void_exclusive (s : ProtocolState) (hs : supportedState s = true)
    (hi : identified s.obs = true) :
    (claimAction s.obs = .publish →
      withdrawAction (stepTransition s (.claim .durable)).obs .durable ≠ .provenVoid) ∧
    (withdrawAction s.obs .durable = .provenVoid →
      claimAction (stepTransition s (.withdraw .durable)).obs ≠ .publish) := by
  constructor
  · intro h
    simp [stepTransition, hs, hi, evolve, h, withdrawAction] <;> grind
  · intro h
    simp [stepTransition, hs, hi, evolve, h, terminalize, claimAction] <;> grind

theorem not_started_requires_nonexecution_proof (s : ProtocolState) (h : notStarted s = true) :
    s.everClaimed = false ∧
      ((s.everVisible = false ∧ (s.obs.publication = .absent ∨ s.obs.publication = .indexOnly)) ∨
       (s.obs.arbiter = .void ∧ s.obs.terminal = .void ∧
        (s.phase = .tombstoneDurable ∨ s.phase = .liveEntriesRemoved))) := by
  simp [notStarted, and_assoc] at h
  obtain ⟨hs, _, hc, hv⟩ := h
  refine ⟨hc, ?_⟩
  rcases hv with hv | ⟨ha, ht⟩
  · left
    simp [supportedState, hv] at hs
    exact ⟨hv, by grind⟩
  · right
    refine ⟨ha, ht, ?_⟩
    cases hp : s.phase <;> cases hv : s.everVisible <;>
      simp [supportedState, hp, hv, ha, ht] at hs ⊢

theorem ever_claimed_never_refunded (s : ProtocolState) (events : List Event)
    (h : s.everClaimed = true) :
    (events.foldl stepTransition s).everClaimed = true ∧
    notStarted (events.foldl stepTransition s) = false := by
  induction events generalizing s with
  | nil => simp [notStarted, h]
  | cons e es ih =>
    apply ih (stepTransition s e)
    unfold stepTransition
    split <;> simp [h]

theorem indeterminate_publish_is_not_refundable (s : ProtocolState) (outcome : IoOutcome)
    (occupied capacity : U8) (hs : supportedState s = true) (hi : identified s.obs = true)
    (hv : s.everVisible = false) (ha : s.obs.waiter = .alive) (hc : occupied < capacity)
    (ho : outcome = .visibleUncertain ∨ outcome = .failedUnknown ∨ outcome = .alreadyExists) :
    classifyPublish outcome = .unknown ∧
    notStarted (stepTransition s (.publish outcome occupied capacity)) = false := by
  have hm : s.obs.arbiter = .missing := by
    simp [supportedState, hv] at hs
    grind
  have hu : classifyPublish outcome = .unknown := by
    rcases ho with rfl | rfl | rfl <;> rfl
  exact ⟨hu, by simp [notStarted, stepTransition, hs, hi, evolve, hv, ha, hc, hu, hm]⟩

theorem foreign_proof_never_replaced (o : Observation) (h : o.binding ≠ .matching) :
    claimAction o ≠ .publish ∧ claimAction o ≠ .confirmOwner := by
  cases hb : o.binding <;> simp [claimAction, hb] at h ⊢ <;> grind

theorem claim_requires_live_budget (o : Observation) (h : claimAction o = .publish) :
    o.rootMatches = true ∧ o.requestMatches = true ∧ o.indexReadable = true ∧
    o.publication = .visibleDurable ∧ o.terminal = .none ∧ o.arbiter = .missing ∧
    o.binding = .matching ∧ o.waiter = .alive ∧ o.response = .missing ∧ o.time = .claimable := by
  have hg : faulty o = false ∧ live o = true ∧ o.arbiter ≠ .void ∧ o.arbiter ≠ .claim ∧
      o.binding ≠ .unknown ∧ o.binding ≠ .foreign ∧ o.waiter = .alive ∧
      o.response = .missing ∧ o.time = .claimable := by
    unfold claimAction at h
    repeat' (first | split at h | contradiction)
    all_goals simp_all
  simp [faulty, identified, live] at hg
  have ha : o.arbiter = .missing := by cases h' : o.arbiter <;> grind
  have hb : o.binding = .matching := by cases h' : o.binding <;> grind
  grind

theorem done_requires_bound_ontime_response (o : Observation) (h : collectAction o = .recordDone) :
    identified o = true ∧ live o = true ∧ o.waiter = .alive ∧ o.arbiter = .claim ∧
    o.binding = .matching ∧ o.response = .boundOnTime := by
  unfold collectAction at h
  have hf : faulty o = false := by
    split at h <;> simp_all
  simp [faulty] at hf
  split at h <;> simp_all
  all_goals repeat' (first | split at h | contradiction)
  all_goals simp_all

theorem late_or_abandoned_never_captured (o : Observation)
    (h : o.terminal = .late ∨ o.terminal = .abandoned) :
    collectAction o = .rejectUnknown := by
  rcases h with h | h <;> simp [collectAction, live, h]

theorem replay_requires_identical_semantics (o : Observation) (h : replayAction o = .acknowledge) :
    o.arbiter = .claim ∧ o.binding = .matching ∧ o.replay = .identical ∧
    (o.response ≠ .missing ∨ o.terminal ≠ .none) := by
  cases hr : o.replay <;> simp [replayAction, hr] at h <;> grind

theorem retired_id_never_republished (o : Observation)
    (h : o.publication ≠ .visibleDurable) : replayAction o ≠ .publish := by
  cases hr : o.replay <;> simp [replayAction, live, h, hr] <;> grind

theorem live_waiter_blocks_abandonment (o : Observation) (confirmed : Bool)
    (h : o.waiter ≠ .dead) : recoveryAction o confirmed ≠ .abandonExpired := by
  simp [recoveryAction, h]
  <;> grind

theorem hold_preserves_unresolved_claim (o : Observation) (hp : o.policy = .hold)
    (ha : o.arbiter = .claim) (hr : o.response = .missing) :
    recoveryAction o false ≠ .abandonExpired ∧ recoveryAction o false ≠ .voidDead ∧
    recoveryAction o false ≠ .terminalizeLate := by
  simp [recoveryAction, hp, ha, hr]
  <;> grind

theorem unreadable_is_not_absent (o : Observation) (outcome : IoOutcome)
    (h : o.indexReadable = false ∨ o.arbiter = .unreadable ∨ o.response = .unreadable) :
    claimAction o = .fault ∧ withdrawAction o outcome = .fault ∧
    collectAction o = .rejectUnknown ∧ replayAction o = .fault ∧
    recoveryAction o false ≠ .voidDead := by
  have hf : faulty o = true := by
    rcases h with h | h | h <;> simp [faulty, identified, h]
  simp [claimAction, withdrawAction, collectAction, replayAction, recoveryAction, hf]
  <;> grind

theorem tombstone_precedes_live_removal (p : CleanupPhase) (outcome : CleanupOutcome)
    (h : cleanupStep p outcome = .advance .liveEntriesRemoved) :
    p = .tombstoneDurable ∧ (outcome = .unlinked ∨ outcome = .alreadyAbsent) := by
  cases p <;> cases outcome <;> simp [cleanupStep] at h ⊢

theorem gc_dependencies_precede_tombstone_removal (p : CleanupPhase) (outcome : CleanupOutcome) :
    (cleanupStep p outcome = .advance .dependenciesRemoved →
      p = .liveEntriesRemoved ∧ (outcome = .unlinked ∨ outcome = .alreadyAbsent)) ∧
    (cleanupStep p outcome = .advance .dependenciesSynced →
      p = .dependenciesRemoved ∧ outcome = .synced) ∧
    (cleanupStep p outcome = .advance .tombstoneRemoved →
      p = .dependenciesSynced ∧ (outcome = .unlinked ∨ outcome = .alreadyAbsent)) := by
  cases p <;> cases outcome <;> decide

theorem cleanup_failure_preserves_fence (s : ProtocolState) (outcome : CleanupOutcome)
    (h : outcome = .failed ∨ outcome = .uncertain) :
    stepTransition s (.cleanup outcome) = s := by
  unfold stepTransition
  split
  · rename_i hg
    have he : evolve s (.cleanup outcome) = s := by
      rcases h with rfl | rfl <;> cases hp : s.phase <;> simp [evolve, hp, cleanupStep]
    have hm : (s.everClaimed || decide (s.obs.arbiter = .claim)) = s.everClaimed := by
      by_cases ha : s.obs.arbiter = .claim
      · have hs := hg.1
        cases hc : s.everClaimed
        · cases hp : s.phase <;> cases hv : s.everVisible <;>
            simp [supportedState, hp, hv, hc, ha] at hs
        · rfl
      · simp [ha]
    simp [he, hm]
  · rfl

theorem recoverable_state_progress (s : ProtocolState) (confirmed : Bool) (outcome : CleanupOutcome)
    (hs : supportedState s = true) (hi : identified s.obs = true) :
    (s.phase = .live → s.obs.waiter = .dead →
      (recoveryAction s.obs confirmed = .voidDead ∨
       recoveryAction s.obs confirmed = .terminalizeLate ∨
       recoveryAction s.obs confirmed = .abandonExpired) →
      progressRank (stepTransition s (.recover confirmed)).phase < progressRank s.phase) ∧
    (∀ next, cleanupStep s.phase outcome = .advance next →
      progressRank (stepTransition s (.cleanup outcome)).phase < progressRank s.phase) := by
  constructor
  · intro hp _ action
    rcases action with h | h | h <;>
      simp [stepTransition, hs, hi, evolve, h, hp, terminalize, progressRank]
  · intro next h
    have hr : progressRank next < progressRank s.phase := by
      cases hp : s.phase <;> cases outcome <;> simp [cleanupStep, hp] at h <;>
        subst next <;> decide
    simpa [stepTransition, hs, hi, evolve, h] using hr

end Agmi.SpoolArbiter
