namespace Agmi.Lifecycle

inductive Phase where
  | none
  | prepared
  | quiescing
  | converting
  | runtimeReady
  | restoring
  | complete
  deriving DecidableEq, Repr

inductive Selection where
  | source
  | target
  | same
  | foreign
  deriving DecidableEq, Repr

inductive Conversion where
  | compatible
  | needed
  | decision
  | approved
  | journalReady
  | configCommitted
  | sealedComplete
  | conflict
  deriving DecidableEq, Repr

inductive Shift where
  | exact
  | uniform
  | partialRefresh
  | unsupported
  deriving DecidableEq, Repr

inductive Init where
  | fresh
  | privateReady
  | published
  | bound
  | established
  | broken
  deriving DecidableEq, Repr

inductive Mutation where
  | inspect
  | rejected
  | validated
  | inherited
  deriving DecidableEq, Repr

inductive Step where
  | hold
  | awaitDecision
  | adoptAndRepreview
  | quiesce
  | pause
  | switch
  | convert
  | resume
  | finishShift
  | markReady
  | restore
  | verifyComplete
  | clearSource
  | clearTarget
  | clearComplete
  | «initialize»
  | publish
  | bind
  | markEstablished
  | ready
  deriving DecidableEq, Repr

structure State where
  phase : Phase
  selected : Selection
  conversion : Conversion
  shift : Shift
  init : Init
  cancelled : Bool
  pausePending : Bool
  decision : Bool
  deriving DecidableEq, Repr

structure Evidence where
  lease : Bool
  nonce : Bool
  pins : Bool
  compatible : Bool
  authority : Bool
  approved : Bool
  stopped : Bool
  inputs : Bool
  definitions : Bool
  loaded : Bool
  ready : Bool
  ownedPause : Bool
  sourceUnchanged : Bool
  noSeal : Bool
  exactDestination : Bool
  shiftProven : Bool
  explicitResume : Bool
  absentBinding : Bool
  emptyMarker : Bool
  absentFinal : Bool
  activeIntentCurrent : Bool
  deriving DecidableEq, Repr

def isCommitted (conversion : Conversion) : Bool :=
  match conversion with
  | Conversion.journalReady | Conversion.configCommitted | Conversion.sealedComplete => true
  | _ => false

def cancel (old : Bool) (command : Mutation) (lease : Bool) (nonce : Bool) : Bool :=
  old || (command == Mutation.validated && lease && nonce)

def startup (s : State) (e : Evidence) : Bool :=
  match s.phase with
  | Phase.none => e.pins && e.compatible && e.authority && e.loaded && e.ready
  | Phase.runtimeReady | Phase.restoring | Phase.complete =>
    (s.selected == Selection.target || s.selected == Selection.same) &&
      e.pins && e.compatible && e.authority && e.definitions && e.loaded && e.ready
  | Phase.prepared | Phase.quiescing | Phase.converting => false

def «initialize» (s : State) (e : Evidence) : Step :=
  match s.init with
  | Init.fresh =>
    if e.stopped && e.absentFinal && e.absentBinding && e.emptyMarker && e.noSeal then
      Step.«initialize»
    else
      Step.hold
  | Init.privateReady =>
    if e.stopped && e.absentFinal && e.absentBinding && e.emptyMarker then
      Step.publish
    else
      Step.hold
  | Init.published =>
    if e.stopped && e.absentBinding && e.emptyMarker && e.authority then
      Step.bind
    else
      Step.hold
  | Init.bound =>
    if e.stopped && e.authority && e.exactDestination then
      Step.markEstablished
    else
      Step.hold
  | Init.established =>
    if e.authority && e.exactDestination then
      Step.ready
    else
      Step.hold
  | Init.broken => Step.hold

def migration (s : State) (e : Evidence) : Step :=
  match s.conversion with
  | Conversion.compatible =>
    if e.authority && e.exactDestination && e.noSeal && s.shift == Shift.exact then
      Step.ready
    else if s.shift == Shift.uniform && e.shiftProven && e.noSeal && e.stopped then
      Step.adoptAndRepreview
    else
      Step.hold
  | Conversion.needed | Conversion.decision =>
    if !e.noSeal then
      Step.hold
    else if s.shift == Shift.uniform && e.shiftProven && e.stopped then
      Step.adoptAndRepreview
    else if e.stopped && e.authority && e.exactDestination && s.shift == Shift.exact then
      Step.awaitDecision
    else
      Step.hold
  | Conversion.approved =>
    if !e.noSeal then
      Step.hold
    else if e.stopped && e.approved && e.authority && e.exactDestination && s.shift == Shift.exact then
      Step.convert
    else if e.stopped && s.shift == Shift.uniform && e.shiftProven then
      Step.adoptAndRepreview
    else
      Step.hold
  | Conversion.journalReady | Conversion.configCommitted =>
    if e.stopped && e.approved && e.authority && e.explicitResume &&
        ((s.shift == Shift.exact && e.exactDestination) ||
          (s.shift == Shift.uniform && e.shiftProven)) then
      Step.resume
    else
      Step.hold
  | Conversion.sealedComplete =>
    if e.stopped && e.approved && e.authority &&
        (s.shift == Shift.uniform || s.shift == Shift.partialRefresh) && e.shiftProven then
      Step.finishShift
    else if e.authority && e.exactDestination && s.shift == Shift.exact then
      Step.ready
    else
      Step.hold
  | Conversion.conflict => Step.hold

def advance (s : State) (e : Evidence) : Step :=
  if !e.lease || !e.nonce || !e.pins || !e.authority ||
      s.selected == Selection.foreign || s.shift == Shift.unsupported then
    Step.hold
  else
    match s.phase with
    | Phase.none =>
      if s.init != Init.established then
        «initialize» s e
      else
        migration s e
    | Phase.prepared =>
      if s.selected != Selection.source && s.selected != Selection.same then
        Step.hold
      else if s.cancelled then
        if !isCommitted s.conversion && e.noSeal && e.sourceUnchanged then
          Step.clearSource
        else
          Step.hold
      else if isCommitted s.conversion || s.conversion == Conversion.conflict ||
          !e.inputs || !e.noSeal then
        Step.hold
      else if s.shift == Shift.uniform && e.shiftProven && e.stopped then
        Step.adoptAndRepreview
      else if s.shift == Shift.exact && e.exactDestination then
        Step.quiesce
      else
        Step.hold
    | Phase.quiescing =>
      if s.selected != Selection.source && s.selected != Selection.same then
        Step.hold
      else if s.cancelled then
        if !isCommitted s.conversion && e.noSeal && e.sourceUnchanged then
          Step.clearSource
        else
          Step.hold
      else if isCommitted s.conversion || s.conversion == Conversion.conflict ||
          !e.inputs || !e.noSeal then
        Step.hold
      else if !e.stopped then
        Step.quiesce
      else if s.shift == Shift.uniform && e.shiftProven then
        Step.adoptAndRepreview
      else if s.shift != Shift.exact || !e.exactDestination then
        Step.hold
      else if s.pausePending && !e.ownedPause then
        Step.pause
      else
        Step.switch
    | Phase.converting =>
      if s.selected == Selection.source then
        if s.cancelled then
          if !isCommitted s.conversion && e.noSeal && e.sourceUnchanged then
            Step.clearSource
          else
            Step.hold
        else if isCommitted s.conversion || s.conversion == Conversion.conflict ||
            !e.inputs || !e.noSeal || !e.stopped then
          Step.hold
        else if s.shift == Shift.uniform && e.shiftProven then
          Step.adoptAndRepreview
        else if s.shift == Shift.exact && e.exactDestination then
          Step.switch
        else
          Step.hold
      else if s.cancelled then
        match s.conversion with
        | Conversion.compatible =>
          if e.noSeal && e.compatible && e.stopped &&
              s.shift == Shift.exact && e.exactDestination then
            if s.decision then
              if e.sourceUnchanged then
                Step.clearSource
              else
                Step.hold
            else if e.definitions && e.loaded then
              Step.clearTarget
            else
              Step.switch
          else if e.noSeal && s.shift == Shift.uniform && e.shiftProven && e.stopped then
            Step.adoptAndRepreview
          else
            Step.hold
        | Conversion.needed | Conversion.decision =>
          if !e.noSeal || !e.stopped then
            Step.hold
          else if s.decision && e.sourceUnchanged then
            Step.clearSource
          else if s.shift == Shift.uniform && e.shiftProven then
            Step.adoptAndRepreview
          else if s.shift == Shift.exact && e.exactDestination then
            Step.awaitDecision
          else
            Step.hold
        | Conversion.approved =>
          if !e.noSeal || !e.stopped then
            Step.hold
          else if e.approved && s.shift == Shift.exact && e.exactDestination then
            Step.convert
          else if s.decision && e.sourceUnchanged then
            Step.clearSource
          else if s.shift == Shift.uniform && e.shiftProven then
            Step.adoptAndRepreview
          else
            Step.hold
        | Conversion.journalReady | Conversion.configCommitted => migration s e
        | Conversion.sealedComplete =>
          if e.stopped && e.approved &&
              (s.shift == Shift.uniform || s.shift == Shift.partialRefresh) &&
              e.shiftProven then
            Step.finishShift
          else if !e.compatible && e.approved && e.explicitResume && e.stopped &&
              s.shift == Shift.exact && e.exactDestination then
            Step.resume
          else if e.compatible && s.shift == Shift.exact && e.exactDestination then
            if e.definitions && e.loaded then
              Step.clearTarget
            else if e.stopped then
              Step.switch
            else
              Step.hold
          else
            Step.hold
        | Conversion.conflict => Step.hold
      else
        match s.conversion with
        | Conversion.compatible =>
          if e.noSeal && e.stopped && e.inputs && e.compatible &&
              s.shift == Shift.exact && e.exactDestination then
            if e.definitions && e.loaded then
              Step.markReady
            else
              Step.switch
          else if e.noSeal && e.stopped && s.shift == Shift.uniform && e.shiftProven then
            Step.adoptAndRepreview
          else
            Step.hold
        | Conversion.needed | Conversion.decision | Conversion.approved |
            Conversion.journalReady | Conversion.configCommitted =>
          if !e.inputs then
            Step.hold
          else
            migration s e
        | Conversion.sealedComplete =>
          if e.stopped && e.approved &&
              (s.shift == Shift.uniform || s.shift == Shift.partialRefresh) &&
              e.shiftProven then
            Step.finishShift
          else if e.stopped && e.inputs && e.compatible &&
              s.shift == Shift.exact && e.exactDestination then
            if e.definitions && e.loaded then
              Step.markReady
            else
              Step.switch
          else
            Step.hold
        | Conversion.conflict => Step.hold
    | Phase.runtimeReady =>
      if (s.selected != Selection.target && s.selected != Selection.same) ||
          !e.compatible || !e.definitions || !e.loaded ||
          s.shift != Shift.exact || !e.exactDestination then
        Step.hold
      else if s.cancelled then
        Step.clearTarget
      else if !e.inputs then
        Step.hold
      else if e.activeIntentCurrent then
        Step.restore
      else
        Step.verifyComplete
    | Phase.restoring =>
      if (s.selected != Selection.target && s.selected != Selection.same) ||
          !e.compatible || !e.definitions || !e.loaded ||
          s.shift != Shift.exact || !e.exactDestination then
        Step.hold
      else if s.cancelled then
        Step.clearTarget
      else if !e.inputs then
        Step.hold
      else if e.ready then
        Step.verifyComplete
      else if e.activeIntentCurrent then
        Step.restore
      else
        Step.verifyComplete
    | Phase.complete =>
      if (s.selected != Selection.target && s.selected != Selection.same) ||
          !e.compatible || !e.definitions || !e.loaded ||
          s.shift != Shift.exact || !e.exactDestination then
        Step.hold
      else if s.cancelled then
        Step.clearTarget
      else
        Step.clearComplete

private theorem initialize_ne_restore (s : State) (e : Evidence) :
    «initialize» s e ≠ Step.restore := by
  unfold «initialize»
  cases s.init <;> simp <;> split <;> decide

private theorem migration_ne_restore (s : State) (e : Evidence) :
    migration s e ≠ Step.restore := by
  unfold migration
  cases s.conversion <;> simp <;>
    repeat (first | split | decide)

private theorem initialize_ne_clearSource (s : State) (e : Evidence) :
    «initialize» s e ≠ Step.clearSource := by
  unfold «initialize»
  cases s.init <;> simp <;> split <;> decide

private theorem migration_ne_clearSource (s : State) (e : Evidence) :
    migration s e ≠ Step.clearSource := by
  unfold migration
  cases s.conversion <;> simp <;>
    repeat (first | split | decide)

private theorem initialize_ne_commit_step (s : State) (e : Evidence) :
    «initialize» s e ≠ Step.convert ∧
    «initialize» s e ≠ Step.resume ∧
    «initialize» s e ≠ Step.finishShift := by
  unfold «initialize»
  cases s.init <;> simp <;> split <;> decide

theorem cancel_monotone (command : Mutation) (lease nonce : Bool) :
    cancel true command lease nonce = true := by
  simp [cancel]

theorem rejected_preserves_restoration (old lease nonce : Bool) :
    cancel old Mutation.rejected lease nonce = old := by
  cases old <;> simp [cancel]

theorem inherited_never_self_cancels (old lease nonce : Bool) :
    cancel old Mutation.inherited lease nonce = old := by
  cases old <;> simp [cancel]

theorem cancelled_never_restores (s : State) (e : Evidence) (h : s.cancelled = true) :
    advance s e ≠ Step.restore := by
  rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
  simp only at h
  subst h
  unfold advance
  split
  · decide
  · cases phase <;> simp only
    · split
      · exact initialize_ne_restore _ e
      · exact migration_ne_restore _ e
    · simp only [↓reduceIte]; repeat (first | split | decide)
    · simp only [↓reduceIte]; repeat (first | split | decide)
    · simp only [↓reduceIte]
      split
      · split <;> decide
      · cases conversion <;> simp only
        · repeat (first | split | decide)
        · repeat (first | split | decide)
        · repeat (first | split | decide)
        · repeat (first | split | decide)
        · exact migration_ne_restore _ e
        · exact migration_ne_restore _ e
        · repeat (first | split | decide)
        · decide
    · simp only [↓reduceIte]; split <;> decide
    · simp only [↓reduceIte]; split <;> decide
    · simp only [↓reduceIte]; split <;> decide

theorem startup_requires_ready_selected_compatible (s : State) (e : Evidence)
    (h : startup s e = true) :
    e.pins = true ∧
    e.compatible = true ∧
    e.authority = true ∧
    e.loaded = true ∧
    e.ready = true ∧
    (s.phase = Phase.none ∨
      ((s.phase = Phase.runtimeReady ∨ s.phase = Phase.restoring ∨ s.phase = Phase.complete) ∧
        (s.selected = Selection.target ∨ s.selected = Selection.same) ∧
        e.definitions = true)) := by
  rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
  unfold startup at h
  cases phase <;> simp_all
  all_goals (cases selected <;> simp_all)

theorem clear_source_requires_no_commit (s : State) (e : Evidence)
    (h : advance s e = Step.clearSource) :
    s.cancelled = true ∧
    isCommitted s.conversion = false ∧
    e.noSeal = true ∧
    e.sourceUnchanged = true := by
  unfold advance at h
  split at h
  · cases h
  · cases hPh : s.phase <;> rw [hPh] at h <;> simp only at h
    · split at h
      · exact False.elim (initialize_ne_clearSource s e h)
      · exact False.elim (migration_ne_clearSource s e h)
    · split at h
      · cases h
      · split at h
        · split at h
          · rename_i _ hCan hCond
            simp_all
          · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · split at h <;> cases h
    · split at h
      · cases h
      · split at h
        · split at h
          · rename_i _ hCan hCond
            simp_all
          · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · split at h
              · cases h
              · split at h
                · cases h
                · split at h <;> cases h
    · split at h
      · split at h
        · split at h
          · rename_i _ hCan hCond
            simp_all
          · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · split at h <;> cases h
      · split at h
        · rename_i _ hCan
          cases hCv : s.conversion <;> rw [hCv] at h <;> simp only at h
          · split at h
            · split at h
              · split at h
                · rename_i hCond _ hSrc
                  simp_all [isCommitted]
                · cases h
              · split at h <;> cases h
            · split at h <;> cases h
          · split at h
            · cases h
            · split at h
              · rename_i hNs hDec
                simp_all [isCommitted]
              · split at h
                · cases h
                · split at h <;> cases h
          · split at h
            · cases h
            · split at h
              · rename_i hNs hDec
                simp_all [isCommitted]
              · split at h
                · cases h
                · split at h <;> cases h
          · split at h
            · cases h
            · split at h
              · cases h
              · split at h
                · rename_i hNs _ hDec
                  simp_all [isCommitted]
                · split at h <;> cases h
          · exact False.elim (migration_ne_clearSource s e h)
          · exact False.elim (migration_ne_clearSource s e h)
          · split at h
            · cases h
            · split at h
              · cases h
              · split at h
                · split at h
                  · cases h
                  · split at h <;> cases h
                · cases h
          · cases h
        · cases hCv : s.conversion <;> rw [hCv] at h <;> simp only at h
          · split at h
            · split at h <;> cases h
            · split at h <;> cases h
          · split at h
            · cases h
            · exact False.elim (migration_ne_clearSource s e h)
          · split at h
            · cases h
            · exact False.elim (migration_ne_clearSource s e h)
          · split at h
            · cases h
            · exact False.elim (migration_ne_clearSource s e h)
          · split at h
            · cases h
            · exact False.elim (migration_ne_clearSource s e h)
          · split at h
            · cases h
            · exact False.elim (migration_ne_clearSource s e h)
          · split at h
            · cases h
            · split at h
              · split at h <;> cases h
              · cases h
          · cases h
    · split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · split at h <;> cases h
    · split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · split at h <;> cases h
    · split at h
      · cases h
      · split at h <;> cases h

private theorem migration_approval_aux (s : State) (e : Evidence)
    (h : migration s e = Step.convert ∨ migration s e = Step.resume ∨
      migration s e = Step.finishShift) :
    e.approved = true ∧ e.authority = true ∧ e.stopped = true := by
  unfold migration at h
  cases hCv : s.conversion <;> rw [hCv] at h <;> simp only at h
  · split at h
    · rcases h with h | h | h <;> cases h
    · split at h <;> (rcases h with h | h | h <;> cases h)
  · split at h
    · rcases h with h | h | h <;> cases h
    · split at h
      · rcases h with h | h | h <;> cases h
      · split at h <;> (rcases h with h | h | h <;> cases h)
  · split at h
    · rcases h with h | h | h <;> cases h
    · split at h
      · rcases h with h | h | h <;> cases h
      · split at h <;> (rcases h with h | h | h <;> cases h)
  · split at h
    · rcases h with h | h | h <;> cases h
    · split at h
      · rename_i _ hCond
        simp_all
      · split at h <;> (rcases h with h | h | h <;> cases h)
  · split at h
    · rename_i hCond
      simp_all
    · rcases h with h | h | h <;> cases h
  · split at h
    · rename_i hCond
      simp_all
    · rcases h with h | h | h <;> cases h
  · split at h
    · rename_i hCond
      simp_all
    · split at h <;> (rcases h with h | h | h <;> cases h)
  · rcases h with h | h | h <;> cases h

private theorem guard_false_implies_fence {s : State} {e : Evidence}
    (h : ¬(!e.lease || !e.nonce || !e.pins || !e.authority ||
      s.selected == Selection.foreign || s.shift == Shift.unsupported) = true) :
    e.lease = true ∧ e.nonce = true ∧ e.pins = true ∧
      e.authority = true ∧ s.selected ≠ Selection.foreign := by
  cases hL : e.lease <;> cases hN : e.nonce <;> cases hP : e.pins <;>
    cases hA : e.authority <;> cases hS : s.selected <;> simp_all

inductive PinClass where
  | same
  | changed
  deriving DecidableEq, Repr

structure PinContext where
  target : PinClass
  authority : PinClass
  inodes : PinClass
  token : PinClass
  deriving DecidableEq, Repr

def pinBoundEvidence (p : PinContext) (e : Evidence) : Evidence :=
  { e with
    pins := e.pins && (p.target == PinClass.same)
    authority := e.authority && (p.authority == PinClass.same)
    approved := e.approved && (p.target == PinClass.same) && (p.token == PinClass.same)
    shiftProven := e.shiftProven && (p.inodes == PinClass.same) }

private theorem advance_approval_aux (s : State) (e : Evidence)
    (h : advance s e = Step.convert ∨ advance s e = Step.resume ∨
      advance s e = Step.finishShift) :
    e.approved = true ∧ e.authority = true ∧ e.stopped = true ∧
    e.lease = true ∧ e.nonce = true ∧ e.pins = true ∧
    s.selected ≠ Selection.foreign := by
  unfold advance at h
  split at h
  · rcases h with h | h | h <;> cases h
  · rename_i hGuard
    have hFence := guard_false_implies_fence hGuard
    have hCore : e.approved = true ∧ e.authority = true ∧ e.stopped = true := by
      cases hPh : s.phase <;> rw [hPh] at h <;> simp only at h
      · split at h
        · have ⟨h1, h2, h3⟩ := initialize_ne_commit_step s e
          rcases h with h | h | h
          · exact False.elim (h1 h)
          · exact False.elim (h2 h)
          · exact False.elim (h3 h)
        · exact migration_approval_aux s e h
      · split at h
        · rcases h with h | h | h <;> cases h
        · split at h
          · split at h <;> (rcases h with h | h | h <;> cases h)
          · split at h
            · rcases h with h | h | h <;> cases h
            · split at h
              · rcases h with h | h | h <;> cases h
              · split at h <;> (rcases h with h | h | h <;> cases h)
      · split at h
        · rcases h with h | h | h <;> cases h
        · split at h
          · split at h <;> (rcases h with h | h | h <;> cases h)
          · split at h
            · rcases h with h | h | h <;> cases h
            · split at h
              · rcases h with h | h | h <;> cases h
              · split at h
                · rcases h with h | h | h <;> cases h
                · split at h
                  · rcases h with h | h | h <;> cases h
                  · split at h <;> (rcases h with h | h | h <;> cases h)
      · split at h
        · split at h
          · split at h <;> (rcases h with h | h | h <;> cases h)
          · split at h
            · rcases h with h | h | h <;> cases h
            · split at h
              · rcases h with h | h | h <;> cases h
              · split at h <;> (rcases h with h | h | h <;> cases h)
        · split at h
          · cases hCv : s.conversion <;> rw [hCv] at h <;> simp only at h
            · split at h
              · split at h
                · split at h <;> (rcases h with h | h | h <;> cases h)
                · split at h <;> (rcases h with h | h | h <;> cases h)
              · split at h <;> (rcases h with h | h | h <;> cases h)
            · split at h
              · rcases h with h | h | h <;> cases h
              · split at h
                · rcases h with h | h | h <;> cases h
                · split at h
                  · rcases h with h | h | h <;> cases h
                  · split at h <;> (rcases h with h | h | h <;> cases h)
            · split at h
              · rcases h with h | h | h <;> cases h
              · split at h
                · rcases h with h | h | h <;> cases h
                · split at h
                  · rcases h with h | h | h <;> cases h
                  · split at h <;> (rcases h with h | h | h <;> cases h)
            · split at h
              · rcases h with h | h | h <;> cases h
              · split at h
                · rename_i hNs hCond
                  simp_all
                · split at h
                  · rcases h with h | h | h <;> cases h
                  · split at h <;> (rcases h with h | h | h <;> cases h)
            · exact migration_approval_aux s e h
            · exact migration_approval_aux s e h
            · split at h
              · rename_i hCond
                simp_all
              · split at h
                · rename_i _ hCond
                  simp_all
                · split at h
                  · split at h
                    · rcases h with h | h | h <;> cases h
                    · split at h <;> (rcases h with h | h | h <;> cases h)
                  · rcases h with h | h | h <;> cases h
            · rcases h with h | h | h <;> cases h
          · cases hCv : s.conversion <;> rw [hCv] at h <;> simp only at h
            · split at h
              · split at h <;> (rcases h with h | h | h <;> cases h)
              · split at h <;> (rcases h with h | h | h <;> cases h)
            · split at h
              · rcases h with h | h | h <;> cases h
              · exact migration_approval_aux s e h
            · split at h
              · rcases h with h | h | h <;> cases h
              · exact migration_approval_aux s e h
            · split at h
              · rcases h with h | h | h <;> cases h
              · exact migration_approval_aux s e h
            · split at h
              · rcases h with h | h | h <;> cases h
              · exact migration_approval_aux s e h
            · split at h
              · rcases h with h | h | h <;> cases h
              · exact migration_approval_aux s e h
            · split at h
              · rename_i hCond
                simp_all
              · split at h
                · split at h <;> (rcases h with h | h | h <;> cases h)
                · rcases h with h | h | h <;> cases h
            · rcases h with h | h | h <;> cases h
      · split at h
        · rcases h with h | h | h <;> cases h
        · split at h
          · rcases h with h | h | h <;> cases h
          · split at h
            · rcases h with h | h | h <;> cases h
            · split at h <;> (rcases h with h | h | h <;> cases h)
      · split at h
        · rcases h with h | h | h <;> cases h
        · split at h
          · rcases h with h | h | h <;> cases h
          · split at h
            · rcases h with h | h | h <;> cases h
            · split at h
              · rcases h with h | h | h <;> cases h
              · split at h <;> (rcases h with h | h | h <;> cases h)
      · split at h
        · rcases h with h | h | h <;> cases h
        · split at h <;> (rcases h with h | h | h <;> cases h)
    exact ⟨hCore.1, hCore.2.1, hCore.2.2, hFence.1, hFence.2.1, hFence.2.2.1, hFence.2.2.2.2⟩

theorem approval_preserves_target_authority (p : PinContext) (s : State) (e : Evidence) :
    let ep := pinBoundEvidence p e
    ((migration s ep = Step.convert ∨ migration s ep = Step.resume ∨
      migration s ep = Step.finishShift) →
      p.target = PinClass.same ∧ p.authority = PinClass.same ∧ p.token = PinClass.same ∧
      ep.approved = true ∧ ep.authority = true ∧ ep.stopped = true) ∧
    ((advance s ep = Step.convert ∨ advance s ep = Step.resume ∨
      advance s ep = Step.finishShift) →
      p.target = PinClass.same ∧ p.authority = PinClass.same ∧ p.token = PinClass.same ∧
      ep.approved = true ∧ ep.authority = true ∧ ep.stopped = true ∧
      ep.lease = true ∧ ep.nonce = true ∧ ep.pins = true ∧
      s.selected ≠ Selection.foreign) ∧
    ((p.target = PinClass.changed ∨ p.authority = PinClass.changed ∨
      p.token = PinClass.changed) →
      migration s ep ≠ Step.convert ∧ migration s ep ≠ Step.resume ∧
      migration s ep ≠ Step.finishShift ∧
      advance s ep ≠ Step.convert ∧ advance s ep ≠ Step.resume ∧
      advance s ep ≠ Step.finishShift) := by
  dsimp only
  have hMig : (migration s (pinBoundEvidence p e) = Step.convert ∨
      migration s (pinBoundEvidence p e) = Step.resume ∨
      migration s (pinBoundEvidence p e) = Step.finishShift) →
      p.target = PinClass.same ∧ p.authority = PinClass.same ∧ p.token = PinClass.same ∧
      (pinBoundEvidence p e).approved = true ∧ (pinBoundEvidence p e).authority = true ∧
      (pinBoundEvidence p e).stopped = true := by
    intro h
    have ⟨hAp, hAu, hSt⟩ := migration_approval_aux s (pinBoundEvidence p e) h
    have hTgt : p.target = PinClass.same := by
      unfold pinBoundEvidence at hAp
      cases hT : p.target <;> simp_all
    have hTok : p.token = PinClass.same := by
      unfold pinBoundEvidence at hAp
      cases hK : p.token <;> simp_all
    have hAuth : p.authority = PinClass.same := by
      unfold pinBoundEvidence at hAu
      cases hA : p.authority <;> simp_all
    exact ⟨hTgt, hAuth, hTok, hAp, hAu, hSt⟩
  have hAdv : (advance s (pinBoundEvidence p e) = Step.convert ∨
      advance s (pinBoundEvidence p e) = Step.resume ∨
      advance s (pinBoundEvidence p e) = Step.finishShift) →
      p.target = PinClass.same ∧ p.authority = PinClass.same ∧ p.token = PinClass.same ∧
      (pinBoundEvidence p e).approved = true ∧ (pinBoundEvidence p e).authority = true ∧
      (pinBoundEvidence p e).stopped = true ∧ (pinBoundEvidence p e).lease = true ∧
      (pinBoundEvidence p e).nonce = true ∧ (pinBoundEvidence p e).pins = true ∧
      s.selected ≠ Selection.foreign := by
    intro h
    have ⟨hAp, hAu, hSt, hL, hN, hP, hSel⟩ := advance_approval_aux s (pinBoundEvidence p e) h
    have hTgt : p.target = PinClass.same := by
      unfold pinBoundEvidence at hAp
      cases hT : p.target <;> simp_all
    have hTok : p.token = PinClass.same := by
      unfold pinBoundEvidence at hAp
      cases hK : p.token <;> simp_all
    have hAuth : p.authority = PinClass.same := by
      unfold pinBoundEvidence at hAu
      cases hA : p.authority <;> simp_all
    exact ⟨hTgt, hAuth, hTok, hAp, hAu, hSt, hL, hN, hP, hSel⟩
  refine ⟨hMig, hAdv, ?_⟩
  intro hChg
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro hEq; have ⟨hT, hA, hK, _⟩ := hMig (Or.inl hEq); rcases hChg with h | h | h <;> simp_all
  · intro hEq; have ⟨hT, hA, hK, _⟩ := hMig (Or.inr (Or.inl hEq)); rcases hChg with h | h | h <;> simp_all
  · intro hEq; have ⟨hT, hA, hK, _⟩ := hMig (Or.inr (Or.inr hEq)); rcases hChg with h | h | h <;> simp_all
  · intro hEq; have ⟨hT, hA, hK, _⟩ := hAdv (Or.inl hEq); rcases hChg with h | h | h <;> simp_all
  · intro hEq; have ⟨hT, hA, hK, _⟩ := hAdv (Or.inr (Or.inl hEq)); rcases hChg with h | h | h <;> simp_all
  · intro hEq; have ⟨hT, hA, hK, _⟩ := hAdv (Or.inr (Or.inr hEq)); rcases hChg with h | h | h <;> simp_all

private theorem shift_nonexact_core (s : State) (e : Evidence) (h : s.shift ≠ Shift.exact) :
    (migration s e = Step.adoptAndRepreview ∨ migration s e = Step.resume ∨
      migration s e = Step.finishShift ∨ migration s e = Step.hold) ∧
    ((migration s e = Step.resume ∨ migration s e = Step.finishShift) →
      e.shiftProven = true ∧ e.approved = true ∧ e.authority = true ∧ e.stopped = true) ∧
    (migration s e = Step.adoptAndRepreview →
      e.shiftProven = true ∧ s.shift = Shift.uniform ∧ e.stopped = true) := by
  rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
  simp only at h ⊢
  unfold migration
  cases shift
  · exact False.elim (h rfl)
  · cases conversion <;> cases e.stopped <;> cases e.approved <;> cases e.authority <;>
      cases e.noSeal <;> cases e.shiftProven <;> cases e.explicitResume <;> simp_all
  · cases conversion <;> cases e.stopped <;> cases e.approved <;> cases e.authority <;>
      cases e.noSeal <;> cases e.shiftProven <;> cases e.explicitResume <;> simp_all
  · cases conversion <;> simp_all

theorem shift_preserves_inodes_and_token (p : PinContext) (s : State) (e : Evidence)
    (h : s.shift ≠ Shift.exact) :
    let ep := pinBoundEvidence p e
    (migration s ep = Step.adoptAndRepreview ∨ migration s ep = Step.resume ∨
      migration s ep = Step.finishShift ∨ migration s ep = Step.hold) ∧
    ((migration s ep = Step.resume ∨ migration s ep = Step.finishShift) →
      p.inodes = PinClass.same ∧ p.token = PinClass.same ∧
      p.target = PinClass.same ∧ p.authority = PinClass.same ∧
      ep.shiftProven = true ∧ ep.approved = true ∧ ep.authority = true ∧ ep.stopped = true) ∧
    (migration s ep = Step.adoptAndRepreview →
      p.inodes = PinClass.same ∧
      ep.shiftProven = true ∧ s.shift = Shift.uniform ∧ ep.stopped = true) ∧
    (p.inodes = PinClass.changed → migration s ep = Step.hold) ∧
    (p.token = PinClass.changed →
      migration s ep ≠ Step.resume ∧ migration s ep ≠ Step.finishShift) := by
  dsimp only
  have ⟨hSteps, hResFin, hAdopt⟩ := shift_nonexact_core s (pinBoundEvidence p e) h
  have hRF : (migration s (pinBoundEvidence p e) = Step.resume ∨
      migration s (pinBoundEvidence p e) = Step.finishShift) →
      p.inodes = PinClass.same ∧ p.token = PinClass.same ∧
      p.target = PinClass.same ∧ p.authority = PinClass.same ∧
      (pinBoundEvidence p e).shiftProven = true ∧ (pinBoundEvidence p e).approved = true ∧
      (pinBoundEvidence p e).authority = true ∧ (pinBoundEvidence p e).stopped = true := by
    intro hM
    have ⟨hSp, hAp, hAu, hSt⟩ := hResFin hM
    have hIn : p.inodes = PinClass.same := by
      unfold pinBoundEvidence at hSp; cases hI : p.inodes <;> simp_all
    have hTg : p.target = PinClass.same := by
      unfold pinBoundEvidence at hAp; cases hT : p.target <;> simp_all
    have hTk : p.token = PinClass.same := by
      unfold pinBoundEvidence at hAp; cases hK : p.token <;> simp_all
    have hAuP : p.authority = PinClass.same := by
      unfold pinBoundEvidence at hAu; cases hA : p.authority <;> simp_all
    exact ⟨hIn, hTk, hTg, hAuP, hSp, hAp, hAu, hSt⟩
  have hAd : migration s (pinBoundEvidence p e) = Step.adoptAndRepreview →
      p.inodes = PinClass.same ∧
      (pinBoundEvidence p e).shiftProven = true ∧ s.shift = Shift.uniform ∧
      (pinBoundEvidence p e).stopped = true := by
    intro hM
    have ⟨hSp, hSh, hSt⟩ := hAdopt hM
    have hIn : p.inodes = PinClass.same := by
      unfold pinBoundEvidence at hSp; cases hI : p.inodes <;> simp_all
    exact ⟨hIn, hSp, hSh, hSt⟩
  refine ⟨hSteps, hRF, hAd, ?_, ?_⟩
  · intro hInChg
    rcases hSteps with hEq | hEq | hEq | hEq
    · have ⟨hIn, _⟩ := hAd hEq; rw [hInChg] at hIn; cases hIn
    · have ⟨hIn, _⟩ := hRF (Or.inl hEq); rw [hInChg] at hIn; cases hIn
    · have ⟨hIn, _⟩ := hRF (Or.inr hEq); rw [hInChg] at hIn; cases hIn
    · exact hEq
  · intro hTkChg
    refine ⟨?_, ?_⟩
    · intro hEq; have ⟨_, hTk, _⟩ := hRF (Or.inl hEq); rw [hTkChg] at hTk; cases hTk
    · intro hEq; have ⟨_, hTk, _⟩ := hRF (Or.inr hEq); rw [hTkChg] at hTk; cases hTk

theorem established_never_fresh (s : State) (e : Evidence) (h : s.init = Init.established) :
    «initialize» s e = Step.ready ∨ «initialize» s e = Step.hold := by
  rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
  simp only at h
  subst h
  unfold «initialize»
  cases e.authority <;> cases e.exactDestination <;> simp

inductive Goal where
  | updated
  | cancelledSource
  | cancelledTarget
  | migrationComplete
  | initialized
  deriving DecidableEq, Repr

inductive Event where
  | apply
  | observe
  | approve
  | crash
  | fail
  | cancel
  deriving DecidableEq, Repr

structure Node where
  state : State
  evidence : Evidence
  goal : Option Goal
  deriving DecidableEq, Repr

def baseFence (e : Evidence) : Bool :=
  e.lease && e.nonce && e.pins && e.authority

def terminalMatches (g : Goal) (s : State) (e : Evidence) : Bool :=
  s.phase == Phase.none &&
  s.init == Init.established &&
  s.selected != Selection.foreign &&
  s.shift == Shift.exact &&
  match g with
  | Goal.initialized =>
    s.conversion == Conversion.compatible && e.exactDestination && e.noSeal
  | Goal.migrationComplete =>
    (s.conversion == Conversion.compatible || s.conversion == Conversion.sealedComplete) &&
      e.exactDestination
  | Goal.updated =>
    !s.cancelled && e.compatible && e.definitions && e.loaded && e.ready && e.exactDestination
  | Goal.cancelledSource =>
    (s.selected == Selection.source || s.selected == Selection.same) &&
      s.cancelled && !isCommitted s.conversion && e.noSeal && e.sourceUnchanged
  | Goal.cancelledTarget =>
    (s.selected == Selection.target || s.selected == Selection.same) &&
      s.cancelled && e.compatible && e.definitions && e.loaded && e.exactDestination

def supported (n : Node) : Bool :=
  let s := n.state
  let e := n.evidence
  if !baseFence e || s.selected == Selection.foreign || s.shift == Shift.unsupported ||
      s.conversion == Conversion.conflict || s.init == Init.broken then
    false
  else
    match n.goal with
    | some g => terminalMatches g s e
    | none =>
      match s.phase with
      | Phase.none =>
        if s.init != Init.established then
          s.shift == Shift.exact && s.conversion == Conversion.compatible && e.stopped &&
            match s.init with
            | Init.fresh => e.absentFinal && e.absentBinding && e.emptyMarker && e.noSeal
            | Init.privateReady => e.absentFinal && e.absentBinding && e.emptyMarker
            | Init.published => e.absentBinding && e.emptyMarker
            | Init.bound => e.exactDestination
            | Init.established | Init.broken => false
        else
          match s.conversion with
          | Conversion.compatible =>
            e.noSeal &&
              ((s.shift == Shift.exact && e.exactDestination) ||
                (s.shift == Shift.uniform && e.shiftProven && e.stopped))
          | Conversion.needed | Conversion.decision =>
            e.noSeal && e.stopped &&
              ((s.shift == Shift.exact && e.exactDestination) ||
                (s.shift == Shift.uniform && e.shiftProven))
          | Conversion.approved =>
            e.noSeal && e.stopped &&
              ((s.shift == Shift.exact && e.exactDestination && e.approved) ||
                (s.shift == Shift.uniform && e.shiftProven))
          | Conversion.journalReady | Conversion.configCommitted =>
            e.stopped && e.approved &&
              ((s.shift == Shift.exact && e.exactDestination) ||
                (s.shift == Shift.uniform && e.shiftProven))
          | Conversion.sealedComplete =>
            (s.shift == Shift.exact && e.exactDestination) ||
              ((s.shift == Shift.uniform || s.shift == Shift.partialRefresh) &&
                e.stopped && e.approved && e.shiftProven)
          | Conversion.conflict => false
      | Phase.prepared =>
        s.init == Init.established &&
          (s.selected == Selection.source || s.selected == Selection.same) &&
          !isCommitted s.conversion && e.noSeal &&
          if s.cancelled then
            e.sourceUnchanged
          else
            e.inputs &&
              (s.conversion != Conversion.compatible || e.compatible) &&
              (s.conversion != Conversion.approved || s.shift != Shift.exact || e.approved) &&
              ((s.shift == Shift.exact && e.exactDestination) ||
                (s.shift == Shift.uniform && e.shiftProven && e.stopped))
      | Phase.quiescing =>
        s.init == Init.established &&
          (s.selected == Selection.source || s.selected == Selection.same) &&
          !isCommitted s.conversion && e.noSeal &&
          if s.cancelled then
            e.sourceUnchanged
          else
            e.inputs &&
              (s.conversion != Conversion.compatible || e.compatible) &&
              (s.conversion != Conversion.approved || s.shift != Shift.exact || e.approved) &&
              ((s.shift == Shift.exact && e.exactDestination) ||
                (s.shift == Shift.uniform && e.shiftProven && e.stopped))
      | Phase.converting =>
        if s.init != Init.established then
          false
        else if s.selected == Selection.source then
          !isCommitted s.conversion && e.noSeal &&
            if s.cancelled then
              e.sourceUnchanged
            else
              e.inputs && e.stopped &&
                (s.conversion != Conversion.compatible || e.compatible) &&
                (s.conversion != Conversion.approved || s.shift != Shift.exact || e.approved) &&
                ((s.shift == Shift.exact && e.exactDestination) ||
                  (s.shift == Shift.uniform && e.shiftProven))
        else
          match s.conversion with
          | Conversion.compatible =>
            e.noSeal && e.stopped &&
              (if s.cancelled then !s.decision || e.sourceUnchanged else e.inputs) &&
              e.compatible &&
              ((s.shift == Shift.exact && e.exactDestination) ||
                (s.shift == Shift.uniform && e.shiftProven))
          | Conversion.needed | Conversion.decision =>
            e.noSeal && e.stopped && (s.cancelled || e.inputs) &&
              ((s.cancelled && s.decision && e.sourceUnchanged) ||
                (s.shift == Shift.exact && e.exactDestination) ||
                (s.shift == Shift.uniform && e.shiftProven))
          | Conversion.approved =>
            e.noSeal && e.stopped && (s.cancelled || e.inputs) &&
              ((e.approved && s.shift == Shift.exact && e.exactDestination) ||
                (s.shift == Shift.uniform && e.shiftProven))
          | Conversion.journalReady | Conversion.configCommitted =>
            e.stopped && e.approved && (s.cancelled || e.inputs) &&
              ((s.shift == Shift.exact && e.exactDestination) ||
                (s.shift == Shift.uniform && e.shiftProven))
          | Conversion.sealedComplete =>
            (e.stopped && e.approved && (s.cancelled || e.inputs) &&
              (s.shift == Shift.uniform || s.shift == Shift.partialRefresh) &&
              e.shiftProven) ||
              (s.shift == Shift.exact && e.exactDestination && e.compatible &&
                (if s.cancelled then (e.definitions && e.loaded) || e.stopped
                 else e.stopped && e.inputs))
          | Conversion.conflict => false
      | Phase.runtimeReady | Phase.restoring =>
        s.init == Init.established &&
          (s.selected == Selection.target || s.selected == Selection.same) &&
          e.compatible && e.definitions && e.loaded &&
          s.shift == Shift.exact && e.exactDestination &&
          (s.cancelled || e.inputs)
      | Phase.complete =>
        s.init == Init.established &&
          (s.selected == Selection.target || s.selected == Selection.same) &&
          e.compatible && e.definitions && e.loaded &&
          s.shift == Shift.exact && e.exactDestination

def convRank (c : Conversion) (sh : Shift) (explicitResume : Bool)
    (definitions : Bool) (loaded : Bool) : Nat :=
  match c with
  | Conversion.compatible =>
    if sh == Shift.exact then
      if definitions && loaded then 1 else 2
    else 3
  | Conversion.needed =>
    if sh == Shift.exact then 11 else 12
  | Conversion.decision =>
    if sh == Shift.exact then 10 else 12
  | Conversion.approved =>
    if sh == Shift.exact then 9 else 13
  | Conversion.journalReady =>
    if explicitResume then 7 else 8
  | Conversion.configCommitted =>
    if explicitResume then 5 else 6
  | Conversion.sealedComplete =>
    match sh with
    | Shift.exact =>
      if definitions && loaded then 1 else 2
    | Shift.partialRefresh => 3
    | _ => 4
  | Conversion.conflict => 14

def rank (n : Node) : Nat :=
  if n.goal.isSome then
    0
  else
    let s := n.state
    let e := n.evidence
    match s.phase with
    | Phase.none =>
      match s.init with
      | Init.fresh => 4
      | Init.privateReady => 3
      | Init.published => 2
      | Init.bound => 1
      | Init.established => convRank s.conversion s.shift e.explicitResume e.definitions e.loaded
      | Init.broken => 15
    | Phase.prepared =>
      if s.cancelled then 1
      else if s.shift == Shift.uniform then 26 else 25
    | Phase.quiescing =>
      if s.cancelled then 1
      else if !e.stopped then 24
      else if s.shift == Shift.uniform then 23
      else if s.pausePending && !e.ownedPause then 22
      else 21
    | Phase.converting =>
      if s.selected == Selection.source then
        if s.cancelled then 1
        else if s.shift == Shift.uniform then 20 else 19
      else if s.cancelled then
        match s.conversion with
        | Conversion.needed | Conversion.decision =>
          if s.decision && e.sourceUnchanged then 1
          else convRank s.conversion s.shift e.explicitResume e.definitions e.loaded
        | _ => convRank s.conversion s.shift e.explicitResume e.definitions e.loaded
      else
        4 + convRank s.conversion s.shift e.explicitResume e.definitions e.loaded
    | Phase.runtimeReady =>
      if s.cancelled then 1 else 4
    | Phase.restoring =>
      if s.cancelled then 1
      else if e.ready || !e.activeIntentCurrent then 2
      else 3
    | Phase.complete => 1

def applyStep (st : Step) (n : Node) : Option Node :=
  let s := n.state
  let e := n.evidence
  match st with
  | Step.«initialize» =>
    some {
      state := { s with init := Init.privateReady }
      evidence := e
      goal := none
    }
  | Step.publish =>
    some {
      state := { s with init := Init.published }
      evidence := { e with absentFinal := false }
      goal := none
    }
  | Step.bind =>
    some {
      state := { s with init := Init.bound }
      evidence := { e with absentBinding := false, exactDestination := true }
      goal := none
    }
  | Step.markEstablished =>
    some {
      state := { s with init := Init.established, conversion := Conversion.compatible, shift := Shift.exact }
      evidence := { e with emptyMarker := false, noSeal := true }
      goal := some Goal.initialized
    }
  | Step.ready =>
    some {
      state := { s with phase := Phase.none, shift := Shift.exact }
      evidence := e
      goal := some Goal.migrationComplete
    }
  | Step.adoptAndRepreview =>
    let nextConv :=
      if s.conversion == Conversion.approved then Conversion.needed else s.conversion
    let nextApproved :=
      if s.conversion == Conversion.approved then false else e.approved
    some {
      state := { s with conversion := nextConv, shift := Shift.exact }
      evidence := { e with exactDestination := true, approved := nextApproved }
      goal := none
    }
  | Step.quiesce =>
    some {
      state := { s with phase := Phase.quiescing }
      evidence := { e with stopped := true }
      goal := none
    }
  | Step.pause =>
    some {
      state := s
      evidence := { e with ownedPause := true }
      goal := none
    }
  | Step.switch =>
    if s.phase == Phase.converting &&
        (s.selected == Selection.target || s.selected == Selection.same) then
      some {
        state := s
        evidence := { e with definitions := true, loaded := true }
        goal := none
      }
    else
      let nextSel := if s.selected == Selection.same then Selection.same else Selection.target
      some {
        state := { s with phase := Phase.converting, selected := nextSel }
        evidence := { e with definitions := true, loaded := false }
        goal := none
      }
  | Step.convert =>
    some {
      state := { s with conversion := Conversion.journalReady }
      evidence := { e with noSeal := false, explicitResume := false }
      goal := none
    }
  | Step.resume =>
    if s.conversion == Conversion.journalReady then
      some {
        state := { s with conversion := Conversion.configCommitted }
        evidence := { e with explicitResume := false }
        goal := none
      }
    else
      some {
        state := { s with conversion := Conversion.sealedComplete }
        evidence := { e with compatible := true }
        goal := none
      }
  | Step.finishShift =>
    if s.shift == Shift.uniform then
      some {
        state := { s with shift := Shift.partialRefresh }
        evidence := e
        goal := none
      }
    else
      some {
        state := { s with shift := Shift.exact }
        evidence := { e with exactDestination := true, compatible := true }
        goal := none
      }
  | Step.markReady =>
    some {
      state := { s with phase := Phase.runtimeReady }
      evidence := e
      goal := none
    }
  | Step.restore =>
    some {
      state := { s with phase := Phase.restoring }
      evidence := { e with ready := true }
      goal := none
    }
  | Step.verifyComplete =>
    some {
      state := { s with phase := Phase.complete }
      evidence := { e with ready := true }
      goal := none
    }
  | Step.clearSource =>
    let nextSel := if s.selected == Selection.same then Selection.same else Selection.source
    some {
      state := { s with phase := Phase.none, selected := nextSel, shift := Shift.exact }
      evidence := e
      goal := some Goal.cancelledSource
    }
  | Step.clearTarget =>
    some {
      state := { s with phase := Phase.none, shift := Shift.exact }
      evidence := e
      goal := some Goal.cancelledTarget
    }
  | Step.clearComplete =>
    some {
      state := { s with phase := Phase.none, shift := Shift.exact }
      evidence := { e with ready := true }
      goal := some Goal.updated
    }
  | Step.hold | Step.awaitDecision => none

def stepProgress (n : Node) : Option (Event × Node) :=
  if n.goal.isSome then
    none
  else
    let st := advance n.state n.evidence
    match st with
    | Step.awaitDecision =>
      some (Event.approve, {
        state := { n.state with conversion := Conversion.approved, decision := true }
        evidence := { n.evidence with approved := true }
        goal := none
      })
    | Step.hold =>
      if (n.state.conversion == Conversion.journalReady ||
          n.state.conversion == Conversion.configCommitted) &&
          !n.evidence.explicitResume then
        some (Event.approve, {
          state := n.state
          evidence := { n.evidence with explicitResume := true }
          goal := none
        })
      else
        none
    | _ =>
      match applyStep st n with
      | some n' => some (Event.apply, n')
      | none => none

def crashStep (n n' : Node) : Prop :=
  supported n = true ∧
  (n' = n ∨
    (n.goal = none ∧
      ((n.state.phase = Phase.none ∧ n.state.init = Init.privateReady ∧
          n.evidence.noSeal = true ∧
          n' = { n with state := { n.state with init := Init.fresh } }) ∨
       (n.state.phase = Phase.quiescing ∧ n.state.cancelled = false ∧
          n.state.shift = Shift.exact ∧
          n' = { n with evidence := { n.evidence with stopped := false } }) ∨
       ((n.state.phase = Phase.quiescing ∨
           (n.state.phase = Phase.converting ∧ n.state.selected = Selection.source)) ∧
          n.state.cancelled = false ∧ n.state.shift = Shift.exact ∧ n.evidence.stopped = true ∧
          n' = { n with
            state := { n.state with
              phase := Phase.converting,
              selected := if n.state.selected == Selection.same then Selection.same else Selection.target },
            evidence := { n.evidence with definitions := true, loaded := false } }) ∨
       (n.state.phase = Phase.converting ∧
          (n.state.selected = Selection.target ∨ n.state.selected = Selection.same) ∧
          n.evidence.stopped = true ∧
          n' = { n with evidence := { n.evidence with loaded := false } }) ∨
       ((n.state.conversion = Conversion.journalReady ∨
           n.state.conversion = Conversion.configCommitted) ∧
          n' = { n with evidence := { n.evidence with explicitResume := false } }) ∨
       (n.state.conversion = Conversion.sealedComplete ∧
          n.state.shift = Shift.uniform ∧ n.evidence.stopped = true ∧
          n.evidence.approved = true ∧ n.evidence.shiftProven = true ∧
          n' = { n with state := { n.state with shift := Shift.partialRefresh } }) ∨
       (n.state.phase = Phase.restoring ∧ n.state.cancelled = false ∧
          n' = { n with evidence := { n.evidence with ready := false } }))))

inductive next : Node → Event → Node → Prop where
  | progress {n ev n'} :
      supported n = true →
      stepProgress n = some (ev, n') →
      next n ev n'
  | observe {n} :
      supported n = true →
      next n Event.observe n
  | crash {n n'} :
      crashStep n n' →
      next n Event.crash n'
  | fail {n n'} :
      crashStep n n' →
      next n Event.fail n'
  | cancel {n n'} :
      supported n = true →
      n.goal = none →
      n.state.phase ≠ Phase.none →
      n' = { n with state := { n.state with cancelled := true } } →
      supported n' = true →
      next n Event.cancel n'

private theorem stepProgress_event_apply_or_approve {n ev n'}
    (h : stepProgress n = some (ev, n')) :
    ev = Event.apply ∨ ev = Event.approve := by
  unfold stepProgress at h
  split at h
  · cases h
  · cases hAdv : advance n.state n.evidence <;> rw [hAdv] at h <;> simp only at h
    · split at h
      · injection h with hPair
        exact Or.inr (congrArg Prod.fst hPair.symm)
      · cases h
    · injection h with hPair
      exact Or.inr (congrArg Prod.fst hPair.symm)
    all_goals
      cases hApp : applyStep _ n with
      | none => rw [hApp] at h; cases h
      | some x =>
        rw [hApp] at h
        injection h with hPair
        exact Or.inl (congrArg Prod.fst hPair.symm)

private theorem next_crash_or_fail_is_crashStep {n n' ev}
    (hEv : ev = Event.crash ∨ ev = Event.fail)
    (hNext : next n ev n') :
    crashStep n n' := by
  cases hNext with
  | progress _ hP =>
    rcases stepProgress_event_apply_or_approve hP with rfl | rfl <;>
      (rcases hEv with h | h <;> cases h)
  | observe _ =>
    rcases hEv with h | h <;> cases h
  | crash hC => exact hC
  | fail hC => exact hC
  | cancel _ _ _ _ _ =>
    rcases hEv with h | h <;> cases h

theorem crash_preserves_committed_prefix (n n' : Node) (ev : Event)
    (hEv : ev = Event.crash ∨ ev = Event.fail)
    (hNext : next n ev n') :
    (isCommitted n.state.conversion = true →
      isCommitted n'.state.conversion = true ∧ n'.state.conversion = n.state.conversion) ∧
    (n.state.cancelled = true → n'.state.cancelled = true) ∧
    (n.state.init = Init.established → n'.state.init = Init.established) := by
  rcases next_crash_or_fail_is_crashStep hEv hNext with ⟨_, hCases⟩
  rcases hCases with rfl | ⟨_, hSub⟩
  · exact ⟨fun h => ⟨h, rfl⟩, fun h => h, fun h => h⟩
  · rcases hSub with
      ⟨_, hInit, _, rfl⟩ | ⟨_, _, _, rfl⟩ | ⟨_, _, _, _, rfl⟩ | ⟨_, _, _, rfl⟩ |
      ⟨_, rfl⟩ | ⟨_, _, _, _, _, rfl⟩ | ⟨_, _, rfl⟩
    · refine ⟨fun h => ⟨h, rfl⟩, fun h => h, fun h => ?_⟩
      rw [hInit] at h
      cases h
    · exact ⟨fun h => ⟨h, rfl⟩, fun h => h, fun h => h⟩
    · exact ⟨fun h => ⟨h, rfl⟩, fun h => h, fun h => h⟩
    · exact ⟨fun h => ⟨h, rfl⟩, fun h => h, fun h => h⟩
    · exact ⟨fun h => ⟨h, rfl⟩, fun h => h, fun h => h⟩
    · exact ⟨fun h => ⟨h, rfl⟩, fun h => h, fun h => h⟩
    · exact ⟨fun h => ⟨h, rfl⟩, fun h => h, fun h => h⟩

private theorem crash_switch_unloaded_supported (s : State) (e : Evidence)
    (hSup : supported { state := s, evidence := e, goal := none } = true)
    (hLoc : s.phase = Phase.quiescing ∨
      (s.phase = Phase.converting ∧ s.selected = Selection.source))
    (hCan : s.cancelled = false)
    (hSh : s.shift = Shift.exact)
    (hSt : e.stopped = true) :
    supported {
      state := { s with
        phase := Phase.converting,
        selected := if s.selected == Selection.same then Selection.same else Selection.target },
      evidence := { e with definitions := true, loaded := false },
      goal := none } = true := by
  rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
  simp only at hLoc hCan hSh hSt hSup ⊢
  subst hCan; subst hSh
  unfold supported at hSup ⊢
  dsimp only at hSup ⊢
  have hBf : baseFence { e with definitions := true, loaded := false } = baseFence e := rfl
  rw [hBf]
  cases hB : baseFence e
  · simp [hB] at hSup
  · cases init <;> try (rcases hLoc with rfl | ⟨rfl, rfl⟩ <;> simp [hB] at hSup; done)
    rcases hLoc with rfl | ⟨rfl, rfl⟩
    · cases selected <;> try (simp [hB] at hSup; done)
      all_goals (cases conversion <;> simp [hB, hSt, isCommitted] at hSup ⊢ <;> simp_all)
    · cases conversion <;> simp [hB, hSt, isCommitted] at hSup ⊢ <;> simp_all

private theorem crash_converting_unloaded_supported (s : State) (e : Evidence)
    (hSup : supported { state := s, evidence := e, goal := none } = true)
    (hPh : s.phase = Phase.converting)
    (hSel : s.selected = Selection.target ∨ s.selected = Selection.same)
    (hSt : e.stopped = true) :
    supported { state := s, evidence := { e with loaded := false }, goal := none } = true := by
  rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
  simp only at hPh hSel hSt hSup ⊢
  subst hPh
  unfold supported at hSup ⊢
  dsimp only at hSup ⊢
  have hBf : baseFence { e with loaded := false } = baseFence e := rfl
  rw [hBf]
  have hSelNeF : (selected == Selection.foreign) = false := by rcases hSel with rfl | rfl <;> rfl
  have hSelNeS : (selected == Selection.source) = false := by rcases hSel with rfl | rfl <;> rfl
  rw [hSelNeF] at hSup ⊢
  cases hB : baseFence e
  · simp [hB] at hSup
  · cases init <;> try (simp [hB] at hSup; done)
    cases conversion
    case sealedComplete =>
      simp [hB, hSelNeS, hSt] at hSup ⊢
      cases cancelled <;> simp_all
    all_goals
      simp only [hB, hSelNeS] at hSup ⊢
      exact hSup

theorem crash_preserves_supported (n n' : Node) (ev : Event)
    (hEv : ev = Event.crash ∨ ev = Event.fail)
    (hNext : next n ev n') :
    supported n' = true := by
  rcases next_crash_or_fail_is_crashStep hEv hNext with ⟨hSup, hCases⟩
  rcases hCases with rfl | ⟨hGoal, hSub⟩
  · exact hSup
  · rcases n with ⟨s, e, g⟩
    simp only at hGoal hSup hSub
    subst hGoal
    rcases hSub with
      ⟨hPh, hIn, hNs, rfl⟩ | ⟨hPh, hCan, hSh, rfl⟩ | ⟨hLoc, hCan, hSh, hSt, rfl⟩ |
      ⟨hPh, hSel, hSt, rfl⟩ | ⟨hConv, rfl⟩ | ⟨hConv, hSh, hSt, hAp, hSp, rfl⟩ |
      ⟨hPh, hCan, rfl⟩
    · rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
      simp only at hPh hIn hSup ⊢
      subst hPh; subst hIn
      unfold supported at hSup ⊢
      cases hB : baseFence e <;> cases selected <;> cases shift <;> cases conversion <;> simp_all [baseFence]
    · rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
      simp only at hPh hCan hSh hSup ⊢
      subst hPh; subst hCan; subst hSh
      unfold supported at hSup ⊢
      cases hB : baseFence e <;> cases selected <;> cases init <;> cases conversion <;> simp_all [baseFence, isCommitted]
    · exact crash_switch_unloaded_supported s e hSup hLoc hCan hSh hSt
    · exact crash_converting_unloaded_supported s e hSup hPh hSel hSt
    · rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
      simp only at hConv hSup ⊢
      unfold supported at hSup ⊢
      have hBf : baseFence { e with explicitResume := false } = baseFence e := rfl
      simp only [hBf]
      exact hSup
    · rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
      simp only at hConv hSh hSup ⊢
      subst hConv; subst hSh
      unfold supported at hSup ⊢
      cases hB : baseFence e
      · simp [hB] at hSup
      · cases hS : (selected == Selection.foreign)
        · cases init <;> cases phase <;> simp_all [isCommitted]
        · simp [hB, hS] at hSup
    · rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
      simp only at hPh hCan hSup ⊢
      subst hPh; subst hCan
      unfold supported at hSup ⊢
      have hBf : baseFence { e with ready := false } = baseFence e := rfl
      simp only [hBf]
      exact hSup

private def checkStepProgress (n : Node) : Bool :=
  match stepProgress n with
  | some (_, n') => supported n' && decide (rank n' < rank n)
  | none => false

private theorem stepProgress_of_check {n : Node} (h : checkStepProgress n = true) :
    ∃ ev n', stepProgress n = some (ev, n') ∧ supported n' = true ∧ rank n' < rank n := by
  unfold checkStepProgress at h
  cases hS : stepProgress n with
  | none => rw [hS] at h; cases h
  | some p =>
    rw [hS] at h
    rcases p with ⟨ev, n'⟩
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    exact ⟨ev, n', rfl, h.1, h.2⟩

private theorem baseFence_elim {e : Evidence} (h : baseFence e = true) :
    e.lease = true ∧ e.nonce = true ∧ e.pins = true ∧ e.authority = true := by
  unfold baseFence at h
  cases hL : e.lease <;> cases hN : e.nonce <;> cases hP : e.pins <;> cases hA : e.authority <;> simp_all

private theorem check_none (s : State) (e : Evidence)
    (hPh : s.phase = Phase.none)
    (hSup : supported { state := s, evidence := e, goal := none } = true) :
    checkStepProgress { state := s, evidence := e, goal := none } = true := by
  rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
  simp only at hPh hSup ⊢
  subst hPh
  unfold supported at hSup
  cases hBase : baseFence e
  · simp [hBase] at hSup
  · have ⟨hL, hN, hP, hA⟩ := baseFence_elim hBase
    have hSelNe : (selected == Selection.foreign) = false := by
      cases hF : (selected == Selection.foreign) <;> simp_all
    have hSelBne : (selected != Selection.foreign) = true := by
      cases selected <;> simp_all
    cases init
    case broken => simp [hBase] at hSup
    case fresh =>
      cases shift <;> cases conversion <;> simp [hBase, hSelNe] at hSup
      simp_all [checkStepProgress, stepProgress, advance, «initialize», applyStep, supported,
        baseFence, rank]
    case privateReady =>
      cases shift <;> cases conversion <;> simp [hBase, hSelNe] at hSup
      simp_all [checkStepProgress, stepProgress, advance, «initialize», applyStep, supported,
        baseFence, rank]
    case published =>
      cases shift <;> cases conversion <;> simp [hBase, hSelNe] at hSup
      simp_all [checkStepProgress, stepProgress, advance, «initialize», applyStep, supported,
        baseFence, rank]
    case bound =>
      cases shift <;> cases conversion <;> simp [hBase, hSelNe] at hSup
      simp_all [checkStepProgress, stepProgress, advance, «initialize», applyStep, supported,
        terminalMatches, baseFence, rank]
    case established =>
      cases conversion <;> cases shift <;> simp [hBase, hSelNe] at hSup
      all_goals
        cases hExR : e.explicitResume <;> cases hDef : e.definitions <;> cases hLd : e.loaded <;>
          simp_all [checkStepProgress, stepProgress, advance, migration, applyStep, supported,
            terminalMatches, baseFence, rank, convRank]

private theorem check_prepared (s : State) (e : Evidence)
    (hPh : s.phase = Phase.prepared)
    (hSup : supported { state := s, evidence := e, goal := none } = true) :
    checkStepProgress { state := s, evidence := e, goal := none } = true := by
  rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
  simp only at hPh hSup ⊢
  subst hPh
  unfold supported at hSup
  cases hBase : baseFence e
  · simp [hBase] at hSup
  · have ⟨hL, hN, hP, hA⟩ := baseFence_elim hBase
    cases init <;> try (simp [hBase] at hSup; done)
    cases selected <;> try (simp [hBase] at hSup; done)
    all_goals
      cases cancelled <;> cases shift <;> cases conversion <;> simp [hBase, isCommitted] at hSup
      all_goals
        clear hBase
        simp_all [checkStepProgress, stepProgress, advance, applyStep, supported,
          terminalMatches, baseFence, rank, isCommitted]
        try (split <;> decide)

private theorem check_quiescing (s : State) (e : Evidence)
    (hPh : s.phase = Phase.quiescing)
    (hSup : supported { state := s, evidence := e, goal := none } = true) :
    checkStepProgress { state := s, evidence := e, goal := none } = true := by
  rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
  simp only at hPh hSup ⊢
  subst hPh
  unfold supported at hSup
  cases hBase : baseFence e
  · simp [hBase] at hSup
  · have ⟨hL, hN, hP, hA⟩ := baseFence_elim hBase
    cases init <;> try (simp [hBase] at hSup; done)
    cases selected <;> try (simp [hBase] at hSup; done)
    all_goals
      cases cancelled <;> cases shift <;> cases conversion <;> simp [hBase, isCommitted] at hSup
      all_goals
        clear hBase
        cases hSt : e.stopped <;> cases pausePending <;> cases hOp : e.ownedPause <;>
          simp_all [checkStepProgress, stepProgress, advance, applyStep, supported,
            terminalMatches, baseFence, rank, convRank, isCommitted]

private theorem check_converting_source (s : State) (e : Evidence)
    (hPh : s.phase = Phase.converting)
    (hSel : s.selected = Selection.source)
    (hSup : supported { state := s, evidence := e, goal := none } = true) :
    checkStepProgress { state := s, evidence := e, goal := none } = true := by
  rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
  simp only at hPh hSel hSup ⊢
  subst hPh; subst hSel
  unfold supported at hSup
  cases hBase : baseFence e
  · simp [hBase] at hSup
  · have ⟨hL, hN, hP, hA⟩ := baseFence_elim hBase
    cases init <;> try (simp [hBase] at hSup; done)
    cases cancelled <;> cases shift <;> cases conversion <;> simp [hBase, isCommitted] at hSup
    all_goals
      clear hBase
      simp_all [checkStepProgress, stepProgress, advance, applyStep, supported,
        terminalMatches, baseFence, rank, convRank, isCommitted]

private theorem check_converting_target_aux (selected : Selection) (conversion : Conversion)
    (shift : Shift) (cancelled pausePending decision : Bool) (e : Evidence)
    (hSel : selected = Selection.target ∨ selected = Selection.same)
    (hSup : supported (Node.mk
      (State.mk Phase.converting selected conversion shift Init.established cancelled pausePending decision)
      e none) = true) :
    checkStepProgress (Node.mk
      (State.mk Phase.converting selected conversion shift Init.established cancelled pausePending decision)
      e none) = true := by
  unfold supported at hSup
  cases hBase : baseFence e
  · simp [hBase] at hSup
  · have ⟨hL, hN, hP, hA⟩ := baseFence_elim hBase
    have hSelNeF : (selected == Selection.foreign) = false := by rcases hSel with rfl | rfl <;> rfl
    have hSelNeS : (selected == Selection.source) = false := by rcases hSel with rfl | rfl <;> rfl
    have hSelBneF : (selected != Selection.foreign) = true := by rcases hSel with rfl | rfl <;> rfl
    have hSelOk : (selected == Selection.target || selected == Selection.same) = true := by
      rcases hSel with rfl | rfl <;> rfl
    cases conversion
    case conflict => simp [hBase, hSelNeF] at hSup
    case compatible =>
      cases shift <;> cases cancelled <;> simp [hBase, hSelNeF, hSelNeS] at hSup <;>
        (clear hBase; cases decision <;> cases hSu : e.sourceUnchanged <;>
          cases hDef : e.definitions <;> cases hLd : e.loaded <;>
          simp_all [checkStepProgress, stepProgress, advance, applyStep, supported,
            terminalMatches, baseFence, rank, convRank, isCommitted] <;>
          (rcases hSel with rfl | rfl <;> simp))
    case needed =>
      cases shift <;> cases cancelled <;> simp [hBase, hSelNeF, hSelNeS] at hSup <;>
        (clear hBase; cases decision <;> cases hSu : e.sourceUnchanged <;>
          simp_all [checkStepProgress, stepProgress, advance, migration, applyStep, supported,
            terminalMatches, baseFence, rank, convRank, isCommitted] <;>
          (rcases hSel with rfl | rfl <;> simp))
    case decision =>
      cases shift <;> cases cancelled <;> simp [hBase, hSelNeF, hSelNeS] at hSup <;>
        (clear hBase; cases decision <;> cases hSu : e.sourceUnchanged <;>
          simp_all [checkStepProgress, stepProgress, advance, migration, applyStep, supported,
            terminalMatches, baseFence, rank, convRank, isCommitted] <;>
          (rcases hSel with rfl | rfl <;> simp))
    case approved =>
      cases shift <;> cases cancelled <;> simp [hBase, hSelNeF, hSelNeS] at hSup <;>
        (clear hBase; cases decision <;> cases hSu : e.sourceUnchanged <;>
          simp_all [checkStepProgress, stepProgress, advance, migration, applyStep,
            supported, terminalMatches, baseFence, rank, convRank, isCommitted] <;>
          (rcases hSel with rfl | rfl <;> simp))
    case journalReady =>
      cases shift <;> cases cancelled <;> simp [hBase, hSelNeF, hSelNeS] at hSup <;>
        (clear hBase; cases hExR : e.explicitResume <;>
          simp_all [checkStepProgress, stepProgress, advance, migration, applyStep, supported,
            baseFence, rank, convRank])
    case configCommitted =>
      cases shift <;> cases cancelled <;> simp [hBase, hSelNeF, hSelNeS] at hSup <;>
        (clear hBase; cases hExR : e.explicitResume <;> cases hDef : e.definitions <;> cases hLd : e.loaded <;>
          simp_all [checkStepProgress, stepProgress, advance, migration, applyStep, supported,
            baseFence, rank, convRank])
    case sealedComplete =>
      cases shift <;> cases cancelled <;> simp [hBase, hSelNeF, hSelNeS] at hSup <;>
        (clear hBase; cases hDef : e.definitions <;> cases hLd : e.loaded <;>
          simp_all [checkStepProgress, stepProgress, advance, applyStep, supported,
            terminalMatches, baseFence, rank, convRank])

private theorem check_converting_target (s : State) (e : Evidence)
    (hPh : s.phase = Phase.converting)
    (hSel : s.selected = Selection.target ∨ s.selected = Selection.same)
    (hSup : supported { state := s, evidence := e, goal := none } = true) :
    checkStepProgress { state := s, evidence := e, goal := none } = true := by
  rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
  simp only at hPh hSel hSup ⊢
  subst hPh
  cases init
  case established =>
    exact check_converting_target_aux selected conversion shift cancelled pausePending decision e hSel hSup
  all_goals
    unfold supported at hSup
    cases hBase : baseFence e <;> simp [hBase] at hSup

private theorem check_tail (s : State) (e : Evidence)
    (hPh : s.phase = Phase.runtimeReady ∨ s.phase = Phase.restoring ∨ s.phase = Phase.complete)
    (hSup : supported { state := s, evidence := e, goal := none } = true) :
    checkStepProgress { state := s, evidence := e, goal := none } = true := by
  rcases s with ⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩
  simp only at hPh hSup ⊢
  unfold supported at hSup
  cases hBase : baseFence e
  · simp [hBase] at hSup
  · have ⟨hL, hN, hP, hA⟩ := baseFence_elim hBase
    have hCvNe : (conversion == Conversion.conflict) = false := by
      cases hC : (conversion == Conversion.conflict) <;> simp_all
    rcases hPh with rfl | rfl | rfl
    · cases init <;> try (simp [hBase, hCvNe] at hSup; done)
      cases shift <;> try (simp [hBase, hCvNe] at hSup; done)
      cases selected <;> cases cancelled <;> simp [hBase, hCvNe] at hSup <;>
        (clear hBase; cases hAi : e.activeIntentCurrent <;>
          simp_all [checkStepProgress, stepProgress, advance, applyStep, supported,
            terminalMatches, baseFence, rank])
    · cases init <;> try (simp [hBase, hCvNe] at hSup; done)
      cases shift <;> try (simp [hBase, hCvNe] at hSup; done)
      cases selected <;> cases cancelled <;> simp [hBase, hCvNe] at hSup <;>
        (clear hBase; cases hRd : e.ready <;> cases hAi : e.activeIntentCurrent <;>
          simp_all [checkStepProgress, stepProgress, advance, applyStep, supported,
            terminalMatches, baseFence, rank])
    · cases init <;> try (simp [hBase, hCvNe] at hSup; done)
      cases shift <;> try (simp [hBase, hCvNe] at hSup; done)
      cases selected <;> cases cancelled <;> simp [hBase, hCvNe] at hSup <;>
        (clear hBase; simp_all [checkStepProgress, stepProgress, advance, applyStep, supported,
          terminalMatches, baseFence, rank])

theorem stepProgress_sound (n : Node) (hSup : supported n = true) (hGoal : n.goal = none) :
    ∃ ev n', stepProgress n = some (ev, n') ∧ supported n' = true ∧ rank n' < rank n := by
  rcases n with ⟨s, e, g⟩
  simp only at hGoal hSup ⊢
  subst hGoal
  apply stepProgress_of_check
  cases hPh : s.phase with
  | none => exact check_none s e hPh hSup
  | prepared => exact check_prepared s e hPh hSup
  | quiescing => exact check_quiescing s e hPh hSup
  | converting =>
    cases hSel : s.selected with
    | source => exact check_converting_source s e hPh hSel hSup
    | target => exact check_converting_target s e hPh (Or.inl hSel) hSup
    | same => exact check_converting_target s e hPh (Or.inr hSel) hSup
    | foreign =>
      unfold supported at hSup
      simp [hSel] at hSup
  | runtimeReady => exact check_tail s e (Or.inl hPh) hSup
  | restoring => exact check_tail s e (Or.inr (Or.inl hPh)) hSup
  | complete => exact check_tail s e (Or.inr (Or.inr hPh)) hSup

theorem supported_nonterminal_enabled (n : Node)
    (hSup : supported n = true) (hGoal : n.goal = none) :
    ∃ ev n', stepProgress n = some (ev, n') ∧ next n ev n' ∧ supported n' = true := by
  rcases stepProgress_sound n hSup hGoal with ⟨ev, n', hStep, hSup', _⟩
  exact ⟨ev, n', hStep, next.progress hSup hStep, hSup'⟩

theorem progress_step_decreases (n n' : Node) (ev : Event)
    (hSup : supported n = true) (hGoal : n.goal = none)
    (hStep : stepProgress n = some (ev, n')) :
    rank n' < rank n := by
  rcases stepProgress_sound n hSup hGoal with ⟨ev2, n2, hStep2, _, hLt⟩
  rw [hStep] at hStep2
  injection hStep2 with hPair
  cases hPair
  exact hLt

inductive ProgressReachable : Node → Node → Prop where
  | refl (n : Node) : ProgressReachable n n
  | step {n ev n' n''} :
      supported n = true →
      stepProgress n = some (ev, n') →
      ProgressReachable n' n'' →
      ProgressReachable n n''

theorem progress_reachable_of_invariant
    (P : Node → Prop)
    (hPres : ∀ n ev n', supported n = true → n.goal = none → P n →
      stepProgress n = some (ev, n') → P n') :
    ∀ k (n : Node), rank n ≤ k → supported n = true → P n →
      ∃ n', ProgressReachable n n' ∧ supported n' = true ∧ n'.goal.isSome = true ∧ P n' := by
  intro k
  induction k with
  | zero =>
    intro n hRk hSup hP
    cases hG : n.goal with
    | some g =>
      exact ⟨n, ProgressReachable.refl n, hSup, by simp [hG], hP⟩
    | none =>
      rcases stepProgress_sound n hSup hG with ⟨_, _, _, _, hLt⟩
      omega
  | succ k ih =>
    intro n hRk hSup hP
    cases hG : n.goal with
    | some g =>
      exact ⟨n, ProgressReachable.refl n, hSup, by simp [hG], hP⟩
    | none =>
      rcases stepProgress_sound n hSup hG with ⟨ev, n', hStep, hSup', hLt⟩
      have hP' : P n' := hPres n ev n' hSup hG hP hStep
      have hRk' : rank n' ≤ k := by omega
      rcases ih n' hRk' hSup' hP' with ⟨nf, hReach, hSupF, hTerm, hPF⟩
      exact ⟨nf, ProgressReachable.step hSup hStep hReach, hSupF, hTerm, hPF⟩

private def stepPreserves (inv : Node → Bool) (n : Node) : Bool :=
  match stepProgress n with
  | some (_, n') => inv n'
  | none => true

private theorem inv_of_stepPreserves {inv : Node → Bool} {n ev n'}
    (hCheck : stepPreserves inv n = true)
    (hStep : stepProgress n = some (ev, n')) :
    inv n' = true := by
  unfold stepPreserves at hCheck
  rw [hStep] at hCheck
  exact hCheck

private def uncancelledUpdateInv (m : Node) : Bool :=
  match m.goal with
  | none => m.state.init == Init.established && !m.state.cancelled && m.state.phase != Phase.none
  | some g => g == Goal.updated

private def cancelledUpdateInv (m : Node) : Bool :=
  match m.goal with
  | none => m.state.init == Init.established && m.state.cancelled && m.state.phase != Phase.none
  | some g => g == Goal.cancelledTarget || g == Goal.cancelledSource

private def pinnedInv (m : Node) : Bool :=
  match m.goal with
  | none =>
    m.state.init == Init.established &&
      match m.state.phase with
      | Phase.none | Phase.runtimeReady | Phase.restoring | Phase.complete => true
      | Phase.converting =>
        (m.state.selected == Selection.target || m.state.selected == Selection.same) &&
          (isCommitted m.state.conversion ||
            (m.state.conversion == Conversion.approved && m.state.shift == Shift.exact &&
              m.evidence.approved && m.evidence.exactDestination))
      | Phase.prepared | Phase.quiescing => false
  | some g =>
    g == Goal.migrationComplete || g == Goal.updated || g == Goal.cancelledTarget

private def initInv (m : Node) : Bool :=
  match m.goal with
  | none => m.state.phase == Phase.none && m.state.init != Init.established
  | some g => g == Goal.initialized

private theorem stepPreserves_of_advance (inv : Node → Bool) (m : Node) (hGm : m.goal = none)
    (h1 : advance m.state m.evidence = Step.awaitDecision →
      inv { state := { m.state with conversion := Conversion.approved, decision := true },
            evidence := { m.evidence with approved := true }, goal := none } = true)
    (h2 : advance m.state m.evidence = Step.hold →
      (m.state.conversion == Conversion.journalReady || m.state.conversion == Conversion.configCommitted) = true →
      m.evidence.explicitResume = false →
      inv { state := m.state, evidence := { m.evidence with explicitResume := true }, goal := none } = true)
    (h3 : ∀ st n', advance m.state m.evidence = st →
      st ≠ Step.awaitDecision → st ≠ Step.hold →
      applyStep st m = some n' → inv n' = true) :
    stepPreserves inv m = true := by
  unfold stepPreserves stepProgress
  rw [hGm]
  simp only [Option.isSome_none, Bool.false_eq_true, ↓reduceIte]
  cases hSt : advance m.state m.evidence
  · by_cases hCond :
        ((m.state.conversion == Conversion.journalReady ||
          m.state.conversion == Conversion.configCommitted) &&
          !m.evidence.explicitResume) = true
    · simp only [hCond, ↓reduceIte]
      simp only [Bool.and_eq_true, Bool.not_eq_true'] at hCond
      exact h2 hSt hCond.1 hCond.2
    · simp [hCond]
  · exact h1 hSt
  all_goals
    cases hApp : applyStep _ m with
    | none => rfl
    | some n' => exact h3 _ n' hSt (by decide) (by decide) hApp

private def okUncancelled (st : Step) : Bool :=
  match st with
  | Step.«initialize» | Step.publish | Step.bind | Step.markEstablished |
      Step.ready | Step.clearSource | Step.clearTarget => false
  | _ => true

private theorem okUncancelled_migration (s : State) (e : Evidence) :
    okUncancelled (migration s e) = true ∨ migration s e = Step.ready := by
  unfold migration
  cases s.conversion <;> repeat (first | split | simp [okUncancelled])

private theorem okUncancelled_advance (phase : Phase) (selected : Selection)
    (conversion : Conversion) (shift : Shift) (pausePending decision : Bool) (e : Evidence)
    (hPh : phase ≠ Phase.none) :
    okUncancelled (advance
      (State.mk phase selected conversion shift Init.established false pausePending decision) e) = true := by
  unfold advance
  split
  · rfl
  · cases phase
    · exact False.elim (hPh rfl)
    · simp only [Bool.false_eq_true, ↓reduceIte]; repeat (first | split | rfl)
    · simp only [Bool.false_eq_true, ↓reduceIte]; repeat (first | split | rfl)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      split
      · repeat (first | split | rfl)
      · cases conversion <;> dsimp only <;> try (unfold migration; dsimp only)
        all_goals repeat (first | split | rfl)
    · simp only [Bool.false_eq_true, ↓reduceIte]; repeat (first | split | rfl)
    · simp only [Bool.false_eq_true, ↓reduceIte]; repeat (first | split | rfl)
    · simp only [Bool.false_eq_true, ↓reduceIte]; repeat (first | split | rfl)

private theorem uncancelledUpdateInv_pres (m : Node) (hGm : m.goal = none)
    (hInv : uncancelledUpdateInv m = true) :
    stepPreserves uncancelledUpdateInv m = true := by
  rcases m with ⟨⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩, e, g⟩
  simp only at hGm hInv ⊢
  subst hGm
  unfold uncancelledUpdateInv at hInv
  cases init <;> try (simp at hInv; done)
  cases cancelled <;> try (simp at hInv; done)
  have hPh : phase ≠ Phase.none := by cases phase <;> simp_all
  have hOk := okUncancelled_advance phase selected conversion shift pausePending decision e hPh
  apply stepPreserves_of_advance uncancelledUpdateInv _ rfl
  · intro _; simp [uncancelledUpdateInv, hPh]
  · intro _ _ _; simp [uncancelledUpdateInv, hPh]
  · intro st n' hSt _ _ hApp
    rw [hSt] at hOk
    cases st <;> simp [okUncancelled] at hOk <;>
      unfold applyStep at hApp <;> dsimp only at hApp
    all_goals
      try (cases hApp; done)
      try ((split at hApp <;> (injection hApp with hEq; subst hEq; simp [uncancelledUpdateInv, hPh])); done)
      try ((injection hApp with hEq; subst hEq; simp [uncancelledUpdateInv, hPh]); done)

theorem preconversion_completable (n : Node)
    (hSup : supported n = true)
    (hGoal : n.goal = none)
    (hInit : n.state.init = Init.established)
    (hCan : n.state.cancelled = false)
    (hPh : n.state.phase = Phase.prepared ∨ n.state.phase = Phase.quiescing ∨
      (n.state.phase = Phase.converting ∧ n.state.selected = Selection.source)) :
    ∃ n', ProgressReachable n n' ∧ n'.goal = some Goal.updated := by
  have hP0 : uncancelledUpdateInv n = true := by
    unfold uncancelledUpdateInv
    rw [hGoal, hInit, hCan]
    rcases hPh with h | h | ⟨h, _⟩ <;> simp [h]
  have hPres : ∀ m ev m', supported m = true → m.goal = none →
      uncancelledUpdateInv m = true → stepProgress m = some (ev, m') →
      uncancelledUpdateInv m' = true :=
    fun m _ _ _ hGm hPm hStep => inv_of_stepPreserves (uncancelledUpdateInv_pres m hGm hPm) hStep
  rcases progress_reachable_of_invariant (fun m => uncancelledUpdateInv m = true)
      hPres (rank n) n (Nat.le_refl _) hSup hP0 with
    ⟨nf, hReach, _, hTerm, hPF⟩
  cases hG : nf.goal with
  | none => simp [hG] at hTerm
  | some g =>
    unfold uncancelledUpdateInv at hPF
    rw [hG] at hPF
    have hEq : g = Goal.updated := by simpa using hPF
    subst hEq
    exact ⟨nf, hReach, hG⟩

theorem cancelled_preconversion_cleanup_reachable (n : Node)
    (hSup : supported n = true)
    (hGoal : n.goal = none)
    (hInit : n.state.init = Init.established)
    (hCan : n.state.cancelled = true)
    (hPh : n.state.phase = Phase.prepared ∨ n.state.phase = Phase.quiescing ∨
      (n.state.phase = Phase.converting ∧ n.state.selected = Selection.source)) :
    ∃ n', ProgressReachable n n' ∧ n'.goal = some Goal.cancelledSource := by
  rcases stepProgress_sound n hSup hGoal with ⟨ev, n', hStep, _, _⟩
  refine ⟨n', ProgressReachable.step hSup hStep (ProgressReachable.refl n'), ?_⟩
  rcases n with ⟨⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩, e, g⟩
  simp only at hGoal hInit hCan hPh hSup hStep
  subst hGoal; subst hInit; subst hCan
  unfold supported at hSup
  cases hBase : baseFence e
  · simp [hBase] at hSup
  · have ⟨hL, hN, hP, hA⟩ := baseFence_elim hBase
    unfold stepProgress advance applyStep at hStep
    rcases hPh with rfl | rfl | ⟨rfl, rfl⟩
    · cases selected <;> cases shift <;> cases conversion <;> simp_all [isCommitted] <;>
        (rcases hStep with ⟨_, rfl⟩; rfl)
    · cases selected <;> cases shift <;> cases conversion <;> simp_all [isCommitted] <;>
        (rcases hStep with ⟨_, rfl⟩; rfl)
    · cases shift <;> cases conversion <;> simp_all [isCommitted] <;>
        (rcases hStep with ⟨_, rfl⟩; rfl)

private def okCancelled (st : Step) : Bool :=
  match st with
  | Step.«initialize» | Step.publish | Step.bind | Step.markEstablished |
      Step.ready | Step.clearComplete => false
  | _ => true

private theorem okCancelled_advance (phase : Phase) (selected : Selection)
    (conversion : Conversion) (shift : Shift) (pausePending decision : Bool) (e : Evidence)
    (hPh : phase ≠ Phase.none) :
    okCancelled (advance
      (State.mk phase selected conversion shift Init.established true pausePending decision) e) = true := by
  unfold advance
  split
  · rfl
  · cases phase
    · exact False.elim (hPh rfl)
    · simp only [↓reduceIte]; repeat (first | split | rfl)
    · simp only [↓reduceIte]; repeat (first | split | rfl)
    · simp only [↓reduceIte]
      split
      · repeat (first | split | rfl)
      · cases conversion <;> dsimp only <;> try (unfold migration; dsimp only)
        all_goals repeat (first | split | rfl)
    · simp only [↓reduceIte]; repeat (first | split | rfl)
    · simp only [↓reduceIte]; repeat (first | split | rfl)
    · simp only [↓reduceIte]; repeat (first | split | rfl)

private theorem cancelledUpdateInv_pres (m : Node) (hGm : m.goal = none)
    (hInv : cancelledUpdateInv m = true) :
    stepPreserves cancelledUpdateInv m = true := by
  rcases m with ⟨⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩, e, g⟩
  simp only at hGm hInv ⊢
  subst hGm
  unfold cancelledUpdateInv at hInv
  cases init <;> try (simp at hInv; done)
  cases cancelled <;> try (simp at hInv; done)
  have hPh : phase ≠ Phase.none := by cases phase <;> simp_all
  have hOk := okCancelled_advance phase selected conversion shift pausePending decision e hPh
  apply stepPreserves_of_advance cancelledUpdateInv _ rfl
  · intro _; simp [cancelledUpdateInv, hPh]
  · intro _ _ _; simp [cancelledUpdateInv, hPh]
  · intro st n' hSt _ _ hApp
    rw [hSt] at hOk
    cases st <;> simp [okCancelled] at hOk <;>
      unfold applyStep at hApp <;> dsimp only at hApp
    all_goals
      try (cases hApp; done)
      try ((split at hApp <;> (injection hApp with hEq; subst hEq; simp [cancelledUpdateInv, hPh])); done)
      try ((injection hApp with hEq; subst hEq; simp [cancelledUpdateInv, hPh]); done)

theorem cancelled_after_switch_reachable (n : Node)
    (hSup : supported n = true)
    (hGoal : n.goal = none)
    (hInit : n.state.init = Init.established)
    (hCan : n.state.cancelled = true)
    (_hSel : n.state.selected = Selection.target ∨ n.state.selected = Selection.same)
    (hPh : n.state.phase = Phase.converting ∨ n.state.phase = Phase.runtimeReady ∨
      n.state.phase = Phase.restoring ∨ n.state.phase = Phase.complete) :
    ∃ n', ProgressReachable n n' ∧
      (n'.goal = some Goal.cancelledTarget ∨ n'.goal = some Goal.cancelledSource) := by
  have hP0 : cancelledUpdateInv n = true := by
    unfold cancelledUpdateInv
    rw [hGoal, hInit, hCan]
    rcases hPh with h | h | h | h <;> simp [h]
  have hPres : ∀ m ev m', supported m = true → m.goal = none →
      cancelledUpdateInv m = true → stepProgress m = some (ev, m') →
      cancelledUpdateInv m' = true :=
    fun m _ _ _ hGm hPm hStep => inv_of_stepPreserves (cancelledUpdateInv_pres m hGm hPm) hStep
  rcases progress_reachable_of_invariant (fun m => cancelledUpdateInv m = true)
      hPres (rank n) n (Nat.le_refl _) hSup hP0 with
    ⟨nf, hReach, _, hTerm, hPF⟩
  cases hG : nf.goal with
  | none => simp [hG] at hTerm
  | some g =>
    unfold cancelledUpdateInv at hPF
    rw [hG] at hPF
    simp only [Bool.or_eq_true, beq_iff_eq] at hPF
    rcases hPF with rfl | rfl
    · exact ⟨nf, hReach, Or.inl hG⟩
    · exact ⟨nf, hReach, Or.inr hG⟩

private def okPinnedNone (st : Step) : Bool :=
  match st with
  | Step.hold | Step.awaitDecision | Step.adoptAndRepreview | Step.convert |
      Step.resume | Step.finishShift | Step.ready => true
  | _ => false

private def okPinnedTail (st : Step) : Bool :=
  match st with
  | Step.hold | Step.restore | Step.verifyComplete | Step.clearTarget | Step.clearComplete => true
  | _ => false

private def okPinnedConv (st : Step) : Bool :=
  match st with
  | Step.hold | Step.switch | Step.convert | Step.resume | Step.finishShift | Step.markReady | Step.clearTarget => true
  | _ => false

private theorem okPinnedNone_advance (selected : Selection) (conversion : Conversion) (shift : Shift)
    (cancelled pausePending decision : Bool) (e : Evidence) :
    okPinnedNone (advance
      (State.mk Phase.none selected conversion shift Init.established cancelled pausePending decision) e) = true := by
  unfold advance
  split
  · rfl
  · simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
    unfold migration
    cases conversion <;> dsimp only <;> repeat (first | split | rfl)

private theorem okPinnedTail_advance (phase : Phase) (selected : Selection) (conversion : Conversion)
    (shift : Shift) (cancelled pausePending decision : Bool) (e : Evidence)
    (hPh : phase = Phase.runtimeReady ∨ phase = Phase.restoring ∨ phase = Phase.complete) :
    okPinnedTail (advance
      (State.mk phase selected conversion shift Init.established cancelled pausePending decision) e) = true := by
  unfold advance
  split
  · rfl
  · rcases hPh with rfl | rfl | rfl <;> dsimp only <;> repeat (first | split | rfl)

private theorem okPinnedConv_advance (selected : Selection) (conversion : Conversion) (shift : Shift)
    (cancelled pausePending decision : Bool) (e : Evidence)
    (hSel : selected = Selection.target ∨ selected = Selection.same)
    (hCv : isCommitted conversion = true ∨
      (conversion = Conversion.approved ∧ shift = Shift.exact ∧ e.approved = true ∧ e.exactDestination = true)) :
    okPinnedConv (advance
      (State.mk Phase.converting selected conversion shift Init.established cancelled pausePending decision) e) = true := by
  unfold advance
  split
  · rfl
  · have hNeS : (selected == Selection.source) = false := by rcases hSel with rfl | rfl <;> rfl
    simp only [hNeS, Bool.false_eq_true, ↓reduceIte]
    rcases hCv with hComm | ⟨rfl, rfl, hAp, hEx⟩
    · cases conversion <;> simp [isCommitted] at hComm <;>
        cases cancelled <;> dsimp only <;> try (unfold migration; dsimp only)
      all_goals repeat (first | split | rfl)
    · have hNeU : (Shift.exact == Shift.uniform) = false := rfl
      cases cancelled <;> dsimp only <;> try (unfold migration; dsimp only)
      all_goals
        simp only [hAp, hEx, hNeU, beq_self_eq_true, Bool.and_true, Bool.and_false,
          Bool.false_and, Bool.false_eq_true, ↓reduceIte]
        repeat (first | split | rfl)

private theorem pinnedInv_pres (m : Node) (hGm : m.goal = none)
    (hInv : pinnedInv m = true) :
    stepPreserves pinnedInv m = true := by
  rcases m with ⟨⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩, e, g⟩
  simp only at hGm hInv ⊢
  subst hGm
  unfold pinnedInv at hInv
  cases init <;> try (simp at hInv; done)
  cases phase
  case prepared => simp at hInv
  case quiescing => simp at hInv
  case none =>
    have hOk := okPinnedNone_advance selected conversion shift cancelled pausePending decision e
    apply stepPreserves_of_advance pinnedInv _ rfl
    · intro _; rfl
    · intro _ _ _; rfl
    · intro st n' hSt _ _ hApp
      rw [hSt] at hOk
      cases st <;> simp [okPinnedNone] at hOk <;>
        unfold applyStep at hApp <;> dsimp only at hApp
      all_goals
        try (cases hApp; done)
        try ((split at hApp <;> (injection hApp with hEq; subst hEq; simp [pinnedInv])); done)
        try ((injection hApp with hEq; subst hEq; simp [pinnedInv]); done)
  case runtimeReady =>
    have hOk := okPinnedTail_advance Phase.runtimeReady selected conversion shift cancelled pausePending decision e (Or.inl rfl)
    apply stepPreserves_of_advance pinnedInv _ rfl
    · intro _; rfl
    · intro _ _ _; rfl
    · intro st n' hSt _ _ hApp
      rw [hSt] at hOk
      cases st <;> simp [okPinnedTail] at hOk <;>
        unfold applyStep at hApp <;> dsimp only at hApp
      all_goals
        try (cases hApp; done)
        try ((injection hApp with hEq; subst hEq; simp [pinnedInv]); done)
  case restoring =>
    have hOk := okPinnedTail_advance Phase.restoring selected conversion shift cancelled pausePending decision e (Or.inr (Or.inl rfl))
    apply stepPreserves_of_advance pinnedInv _ rfl
    · intro _; rfl
    · intro _ _ _; rfl
    · intro st n' hSt _ _ hApp
      rw [hSt] at hOk
      cases st <;> simp [okPinnedTail] at hOk <;>
        unfold applyStep at hApp <;> dsimp only at hApp
      all_goals
        try (cases hApp; done)
        try ((injection hApp with hEq; subst hEq; simp [pinnedInv]); done)
  case complete =>
    have hOk := okPinnedTail_advance Phase.complete selected conversion shift cancelled pausePending decision e (Or.inr (Or.inr rfl))
    apply stepPreserves_of_advance pinnedInv _ rfl
    · intro _; rfl
    · intro _ _ _; rfl
    · intro st n' hSt _ _ hApp
      rw [hSt] at hOk
      cases st <;> simp [okPinnedTail] at hOk <;>
        unfold applyStep at hApp <;> dsimp only at hApp
      all_goals
        try (cases hApp; done)
        try ((injection hApp with hEq; subst hEq; simp [pinnedInv]); done)
  case converting =>
    have hSel : selected = Selection.target ∨ selected = Selection.same := by
      cases selected <;> simp_all
    have hCv : isCommitted conversion = true ∨
        (conversion = Conversion.approved ∧ shift = Shift.exact ∧ e.approved = true ∧ e.exactDestination = true) := by
      rcases hSel with rfl | rfl <;> cases conversion <;> simp_all [isCommitted]
    have hOk := okPinnedConv_advance selected conversion shift cancelled pausePending decision e hSel hCv
    have hSelOk : (selected == Selection.target || selected == Selection.same) = true := by
      rcases hSel with rfl | rfl <;> rfl
    apply stepPreserves_of_advance pinnedInv _ rfl
    · intro hSt; rw [hSt] at hOk; cases hOk
    · intro _ hJ _
      simp [pinnedInv, hSelOk, isCommitted]
      rcases (by simpa using hJ : conversion = Conversion.journalReady ∨ conversion = Conversion.configCommitted) with rfl | rfl <;> simp
    · intro st n' hSt _ _ hApp
      rw [hSt] at hOk
      cases st <;> simp [okPinnedConv] at hOk <;>
        unfold applyStep at hApp <;> dsimp only at hApp
      all_goals
        try (cases hApp; done)
        try ((split at hApp <;> (injection hApp with hEq; subst hEq; simp [pinnedInv, hSelOk, isCommitted])); done)
        try ((injection hApp with hEq; subst hEq; simp [pinnedInv, hSelOk, isCommitted]); done)
      · simp only [beq_self_eq_true, hSelOk, Bool.and_true, ↓reduceIte] at hApp
        injection hApp with hEq
        subst hEq
        rcases hCv with hComm | ⟨rfl, rfl, hAp, hEx⟩
        · simp [pinnedInv, hSelOk, hComm]
        · simp [pinnedInv, hSelOk, hAp, hEx]
      · rcases hCv with hComm | ⟨rfl, rfl, hAp, hEx⟩
        · split at hApp <;> (injection hApp with hEq; subst hEq; simp [pinnedInv, hSelOk, hComm])
        · rw [advance] at hSt
          split at hSt
          · cases hSt
          · have hNeS : (selected == Selection.source) = false := by rcases hSel with rfl | rfl <;> rfl
            simp only [hNeS, Bool.false_eq_true, ↓reduceIte] at hSt
            have hNeU : (Shift.exact == Shift.uniform) = false := rfl
            cases cancelled <;> try (unfold migration at hSt; dsimp only at hSt)
            all_goals
              simp only [hAp, hEx, hNeU, beq_self_eq_true, Bool.and_true, Bool.and_false,
                Bool.false_and, Bool.false_eq_true, ↓reduceIte] at hSt
              repeat (first | split at hSt | cases hSt)

theorem approved_conversion_pinned_reachable (n : Node)
    (hSup : supported n = true)
    (hGoal : n.goal = none)
    (hInit : n.state.init = Init.established)
    (hConv : n.state.conversion = Conversion.approved ∨
      n.state.conversion = Conversion.journalReady ∨
      n.state.conversion = Conversion.configCommitted ∨
      n.state.conversion = Conversion.sealedComplete)
    (hShift : n.state.shift = Shift.exact)
    (hLoc : n.state.phase = Phase.none ∨
      (n.state.phase = Phase.converting ∧
        (n.state.selected = Selection.target ∨ n.state.selected = Selection.same))) :
    ∃ n', ProgressReachable n n' ∧
      (n'.goal = some Goal.migrationComplete ∨
        n'.goal = some Goal.updated ∨
        n'.goal = some Goal.cancelledTarget) := by
  have hP0 : pinnedInv n = true := by
    unfold pinnedInv
    rw [hGoal, hInit]
    rcases hLoc with hN | ⟨hC, hS⟩
    · simp [hN]
    · rw [hC]
      rcases hConv with hA | hJ | hCfg | hSe
      · unfold supported at hSup
        dsimp only at hSup
        rw [hGoal, hC, hInit, hA, hShift] at hSup
        cases hBase : baseFence n.evidence
        · simp [hBase] at hSup
        · rcases hS with hS | hS
          · simp [hBase, hS] at hSup
            simp [hS, hA, hShift, hSup]
          · simp [hBase, hS] at hSup
            simp [hS, hA, hShift, hSup]
      · rcases hS with hS | hS <;> simp [hS, hJ, isCommitted]
      · rcases hS with hS | hS <;> simp [hS, hCfg, isCommitted]
      · rcases hS with hS | hS <;> simp [hS, hSe, isCommitted]
  have hPres : ∀ m ev m', supported m = true → m.goal = none →
      pinnedInv m = true → stepProgress m = some (ev, m') → pinnedInv m' = true :=
    fun m _ _ _ hGm hPm hStep => inv_of_stepPreserves (pinnedInv_pres m hGm hPm) hStep
  rcases progress_reachable_of_invariant (fun m => pinnedInv m = true)
      hPres (rank n) n (Nat.le_refl _) hSup hP0 with
    ⟨nf, hReach, _, hTerm, hPF⟩
  cases hG : nf.goal with
  | none => simp [hG] at hTerm
  | some g =>
    unfold pinnedInv at hPF
    rw [hG] at hPF
    simp only [Bool.or_eq_true, beq_iff_eq] at hPF
    rcases hPF with (rfl | rfl) | rfl
    · exact ⟨nf, hReach, Or.inl hG⟩
    · exact ⟨nf, hReach, Or.inr (Or.inl hG)⟩
    · exact ⟨nf, hReach, Or.inr (Or.inr hG)⟩

theorem preseal_shift_repreview_reachable (n : Node)
    (hSup : supported n = true)
    (hGoal : n.goal = none)
    (hInit : n.state.init = Init.established)
    (hShift : n.state.shift = Shift.uniform)
    (hConv : n.state.conversion = Conversion.compatible ∨
      n.state.conversion = Conversion.needed ∨
      n.state.conversion = Conversion.decision ∨
      n.state.conversion = Conversion.approved)
    (hLoc : n.state.phase = Phase.none ∨
      (n.state.phase = Phase.converting ∧
        (n.state.selected = Selection.target ∨ n.state.selected = Selection.same) ∧
        n.state.cancelled = false)) :
    ∃ nMid n',
      advance n.state n.evidence = Step.adoptAndRepreview ∧
      stepProgress n = some (Event.apply, nMid) ∧
      nMid.state.shift = Shift.exact ∧
      ProgressReachable n n' ∧
      n'.goal.isSome = true := by
  rcases stepProgress_sound n hSup hGoal with ⟨ev, nMid, hStep, hSupMid, _⟩
  have hAdv : advance n.state n.evidence = Step.adoptAndRepreview := by
    rcases n with ⟨⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩, e, g⟩
    simp only at hGoal hInit hShift hConv hLoc hSup
    subst hGoal; subst hInit; subst hShift
    unfold supported at hSup
    cases hBase : baseFence e
    · simp [hBase] at hSup
    · have ⟨hL, hN, hP, hA⟩ := baseFence_elim hBase
      unfold advance migration
      rcases hLoc with rfl | ⟨rfl, hSel, rfl⟩
      · rcases hConv with rfl | rfl | rfl | rfl <;>
          cases selected <;> simp [hBase] at hSup <;> simp_all
      · rcases hSel with rfl | rfl <;>
          rcases hConv with rfl | rfl | rfl | rfl <;>
          simp [hBase] at hSup <;> simp_all
  have hEvMid : ev = Event.apply ∧ nMid.state.shift = Shift.exact := by
    unfold stepProgress at hStep
    rw [hGoal] at hStep
    simp only [Option.isSome_none, Bool.false_eq_true, ↓reduceIte, hAdv] at hStep
    unfold applyStep at hStep
    simp only at hStep
    injection hStep with hEq
    have hE : ev = Event.apply := congrArg Prod.fst hEq.symm
    have hM : nMid = {
        state := { n.state with
          conversion := if n.state.conversion == Conversion.approved then Conversion.needed else n.state.conversion,
          shift := Shift.exact },
        evidence := { n.evidence with
          exactDestination := true,
          approved := if n.state.conversion == Conversion.approved then false else n.evidence.approved },
        goal := none } := congrArg Prod.snd hEq.symm
    refine ⟨hE, ?_⟩
    rw [hM]
  rcases progress_reachable_of_invariant (fun _ => True)
      (fun _ _ _ _ _ _ _ => trivial) (rank nMid) nMid (Nat.le_refl _) hSupMid trivial with
    ⟨nf, hReachMid, _, hTerm, _⟩
  exact ⟨nMid, nf, hAdv, hEvMid.1 ▸ hStep, hEvMid.2,
    ProgressReachable.step hSup hStep hReachMid, hTerm⟩

theorem sealed_uniform_shift_resume_reachable (n : Node)
    (hSup : supported n = true)
    (hGoal : n.goal = none)
    (hInit : n.state.init = Init.established)
    (_hShift : n.state.shift = Shift.uniform ∨ n.state.shift = Shift.partialRefresh)
    (hConv : n.state.conversion = Conversion.journalReady ∨
      n.state.conversion = Conversion.configCommitted ∨
      n.state.conversion = Conversion.sealedComplete)
    (hLoc : n.state.phase = Phase.none ∨
      (n.state.phase = Phase.converting ∧
        (n.state.selected = Selection.target ∨ n.state.selected = Selection.same))) :
    ∃ n', ProgressReachable n n' ∧
      (n'.goal = some Goal.migrationComplete ∨
        n'.goal = some Goal.updated ∨
        n'.goal = some Goal.cancelledTarget) := by
  have hP0 : pinnedInv n = true := by
    unfold pinnedInv
    rw [hGoal, hInit]
    rcases hLoc with hN | ⟨hC, hS⟩
    · simp [hN]
    · rw [hC]
      rcases hS with hS | hS <;> rcases hConv with hCv | hCv | hCv <;>
        simp [hS, hCv, isCommitted]
  have hPres : ∀ m ev m', supported m = true → m.goal = none →
      pinnedInv m = true → stepProgress m = some (ev, m') → pinnedInv m' = true :=
    fun m _ _ _ hGm hPm hStep => inv_of_stepPreserves (pinnedInv_pres m hGm hPm) hStep
  rcases progress_reachable_of_invariant (fun m => pinnedInv m = true)
      hPres (rank n) n (Nat.le_refl _) hSup hP0 with
    ⟨nf, hReach, _, hTerm, hPF⟩
  cases hG : nf.goal with
  | none => simp [hG] at hTerm
  | some g =>
    unfold pinnedInv at hPF
    rw [hG] at hPF
    simp only [Bool.or_eq_true, beq_iff_eq] at hPF
    rcases hPF with (rfl | rfl) | rfl
    · exact ⟨nf, hReach, Or.inl hG⟩
    · exact ⟨nf, hReach, Or.inr (Or.inl hG)⟩
    · exact ⟨nf, hReach, Or.inr (Or.inr hG)⟩

private def okInit (st : Step) : Bool :=
  match st with
  | Step.hold | Step.«initialize» | Step.publish | Step.bind | Step.markEstablished => true
  | _ => false

private theorem okInit_advance (selected : Selection) (conversion : Conversion) (shift : Shift)
    (init : Init) (cancelled pausePending decision : Bool) (e : Evidence)
    (hInit : init ≠ Init.established) :
    okInit (advance
      (State.mk Phase.none selected conversion shift init cancelled pausePending decision) e) = true := by
  unfold advance
  split
  · rfl
  · have hBne : (init != Init.established) = true := by simp [hInit]
    simp only [hBne, ↓reduceIte]
    unfold «initialize»
    cases init <;> dsimp only
    · split <;> rfl
    · split <;> rfl
    · split <;> rfl
    · split <;> rfl
    · exact False.elim (hInit rfl)
    · rfl

private theorem initInv_pres (m : Node) (hGm : m.goal = none)
    (hInv : initInv m = true) :
    stepPreserves initInv m = true := by
  rcases m with ⟨⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩, e, g⟩
  simp only at hGm hInv ⊢
  subst hGm
  unfold initInv at hInv
  cases phase
  case none =>
    have hInit : init ≠ Init.established := by cases init <;> simp_all
    have hOk := okInit_advance selected conversion shift init cancelled pausePending decision e hInit
    apply stepPreserves_of_advance initInv _ rfl
    · intro hSt; rw [hSt] at hOk; cases hOk
    · intro _ _ _; simp [initInv, hInit]
    · intro st n' hSt _ _ hApp
      rw [hSt] at hOk
      cases st <;> simp [okInit] at hOk <;>
        unfold applyStep at hApp <;> dsimp only at hApp
      all_goals
        try (cases hApp; done)
        try ((injection hApp with hEq; subst hEq; simp [initInv]); done)
  all_goals simp at hInv

theorem first_init_interruption_reachable (n : Node)
    (hSup : supported n = true)
    (hGoal : n.goal = none)
    (hPh : n.state.phase = Phase.none)
    (hInit : n.state.init = Init.fresh ∨ n.state.init = Init.privateReady ∨
      n.state.init = Init.published ∨ n.state.init = Init.bound) :
    ∃ n', ProgressReachable n n' ∧ n'.goal = some Goal.initialized := by
  have hP0 : initInv n = true := by
    unfold initInv
    rw [hGoal, hPh]
    rcases hInit with h | h | h | h <;> simp [h]
  have hPres : ∀ m ev m', supported m = true → m.goal = none →
      initInv m = true → stepProgress m = some (ev, m') → initInv m' = true :=
    fun m _ _ _ hGm hPm hStep => inv_of_stepPreserves (initInv_pres m hGm hPm) hStep
  rcases progress_reachable_of_invariant (fun m => initInv m = true)
      hPres (rank n) n (Nat.le_refl _) hSup hP0 with
    ⟨nf, hReach, _, hTerm, hPF⟩
  cases hG : nf.goal with
  | none => simp [hG] at hTerm
  | some g =>
    unfold initInv at hPF
    rw [hG] at hPF
    have hEq : g = Goal.initialized := by simpa using hPF
    subst hEq
    exact ⟨nf, hReach, hG⟩

theorem supported_deadlock_free (n : Node) (hSup : supported n = true) :
    n.goal.isSome = true ∨ ∃ ev n', next n ev n' ∧ supported n' = true := by
  cases hG : n.goal with
  | some g =>
    exact Or.inl (by simp)
  | none =>
    rcases supported_nonterminal_enabled n hSup hG with ⟨ev, n', _, hNext, hSup'⟩
    exact Or.inr ⟨ev, n', hNext, hSup'⟩

theorem fair_run_eventually_terminal
    (trace : Nat → Node)
    (events : Nat → Event)
    (K : Nat)
    (hSupK : supported (trace K) = true)
    (hTermStutter : ∀ t, (trace t).goal.isSome = true → trace (t + 1) = trace t)
    (hCoop : ∀ t, K ≤ t → (trace t).goal = none →
      trace (t + 1) = trace t ∨ stepProgress (trace t) = some (events t, trace (t + 1)))
    (hFair : ∀ t, K ≤ t → (trace t).goal = none →
      ∃ m, t ≤ m ∧ (trace m).goal = none ∧ stepProgress (trace m) = some (events m, trace (m + 1))) :
    ∃ t, K ≤ t ∧ (trace t).goal.isSome = true := by
  have hSupAll : ∀ d, supported (trace (K + d)) = true := by
    intro d
    induction d with
    | zero => simpa using hSupK
    | succ d ih =>
      rw [← Nat.add_assoc]
      cases hG : (trace (K + d)).goal with
      | some g =>
        rw [hTermStutter (K + d) (by simp [hG])]
        exact ih
      | none =>
        rcases hCoop (K + d) (Nat.le_add_right K d) hG with hStut | hProg
        · rw [hStut]; exact ih
        · rcases stepProgress_sound (trace (K + d)) ih hG with ⟨ev', n', hStep', hSup', _⟩
          rw [hProg] at hStep'
          injection hStep' with hPair
          have hEq : trace (K + d + 1) = n' := congrArg Prod.snd hPair
          rw [hEq]; exact hSup'
  have hRankMono : ∀ t u, K ≤ t → t ≤ u → rank (trace u) ≤ rank (trace t) := by
    intro t u hKt hTu
    have hDiff : u = t + (u - t) := (Nat.add_sub_of_le hTu).symm
    rw [hDiff]
    generalize u - t = delta
    induction delta with
    | zero => exact Nat.le_refl _
    | succ d ih =>
      rw [← Nat.add_assoc]
      have hCur : K ≤ t + d := Nat.le_trans hKt (Nat.le_add_right t d)
      have hCurSup : supported (trace (t + d)) = true := by
        have hEq : K + (t + d - K) = t + d := Nat.add_sub_of_le hCur
        rw [← hEq]
        exact hSupAll (t + d - K)
      cases hG : (trace (t + d)).goal with
      | some g =>
        rw [hTermStutter (t + d) (by simp [hG])]
        exact ih
      | none =>
        rcases hCoop (t + d) hCur hG with hStut | hProg
        · rw [hStut]; exact ih
        · have hLt := progress_step_decreases (trace (t + d)) (trace (t + d + 1)) (events (t + d))
            hCurSup hG hProg
          exact Nat.le_trans (Nat.le_of_lt hLt) ih
  have hBound : ∀ r t, K ≤ t → rank (trace t) ≤ r → ∃ u, t ≤ u ∧ (trace u).goal.isSome = true := by
    intro r
    induction r with
    | zero =>
      intro t hKt hRk
      have hSupT : supported (trace t) = true := by
        have hEq : K + (t - K) = t := Nat.add_sub_of_le hKt
        rw [← hEq]
        exact hSupAll (t - K)
      cases hG : (trace t).goal with
      | some g => exact ⟨t, Nat.le_refl t, by simp [hG]⟩
      | none =>
        rcases stepProgress_sound (trace t) hSupT hG with ⟨_, _, _, _, hLt⟩
        omega
    | succ r ih =>
      intro t hKt hRk
      cases hG : (trace t).goal with
      | some g => exact ⟨t, Nat.le_refl t, by simp [hG]⟩
      | none =>
        rcases hFair t hKt hG with ⟨m, hTm, hGm, hProgM⟩
        have hKm : K ≤ m := Nat.le_trans hKt hTm
        have hSupM : supported (trace m) = true := by
          have hEq : K + (m - K) = m := Nat.add_sub_of_le hKm
          rw [← hEq]
          exact hSupAll (m - K)
        have hLt : rank (trace (m + 1)) < rank (trace m) :=
          progress_step_decreases (trace m) (trace (m + 1)) (events m) hSupM hGm hProgM
        have hMono : rank (trace m) ≤ rank (trace t) := hRankMono t m hKt hTm
        have hRkNext : rank (trace (m + 1)) ≤ r := by omega
        rcases ih (m + 1) (Nat.le_trans hKm (Nat.le_succ m)) hRkNext with ⟨u, hMu, hTermU⟩
        exact ⟨u, Nat.le_trans hTm (Nat.le_trans (Nat.le_succ m) hMu), hTermU⟩
  exact hBound (rank (trace K)) K (Nat.le_refl K) (Nat.le_refl _)

theorem switch_crash_leaves_unloaded_supported (n : Node)
    (hSup : supported n = true)
    (hGoal : n.goal = none)
    (hLoc : n.state.phase = Phase.quiescing ∨
      (n.state.phase = Phase.converting ∧ n.state.selected = Selection.source))
    (hCan : n.state.cancelled = false)
    (hShift : n.state.shift = Shift.exact)
    (hStop : n.evidence.stopped = true) :
    let nCrash : Node := {
      state := { n.state with
        phase := Phase.converting,
        selected := if n.state.selected == Selection.same then Selection.same else Selection.target },
      evidence := { n.evidence with definitions := true, loaded := false },
      goal := none }
    next n Event.crash nCrash ∧ supported nCrash = true := by
  dsimp only
  have hCrash : crashStep n {
      state := { n.state with
        phase := Phase.converting,
        selected := if n.state.selected == Selection.same then Selection.same else Selection.target },
      evidence := { n.evidence with definitions := true, loaded := false },
      goal := none } := by
    refine ⟨hSup, Or.inr ⟨hGoal, Or.inr (Or.inr (Or.inl ⟨hLoc, hCan, hShift, hStop, ?_⟩))⟩⟩
    cases n; simp_all
  have hNext := next.crash hCrash
  exact ⟨hNext, crash_preserves_supported n _ Event.crash (Or.inl rfl) hNext⟩

theorem post_switch_unloaded_recovery_reachable (n : Node)
    (hSup : supported n = true)
    (hGoal : n.goal = none)
    (hPh : n.state.phase = Phase.converting)
    (hSel : n.state.selected = Selection.target ∨ n.state.selected = Selection.same)
    (hConv : n.state.conversion = Conversion.compatible)
    (hShift : n.state.shift = Shift.exact)
    (hStop : n.evidence.stopped = true)
    (hUnloaded : n.evidence.loaded = false)
    (hNoReselect : n.state.cancelled = false ∨ n.state.decision = false) :
    let nReload : Node := {
      state := n.state,
      evidence := { n.evidence with definitions := true, loaded := true },
      goal := none }
    stepProgress n = some (Event.apply, nReload) ∧
    (n.state.cancelled = false →
      ∃ n', ProgressReachable n n' ∧ n'.goal = some Goal.updated) ∧
    (n.state.cancelled = true →
      advance nReload.state nReload.evidence = Step.clearTarget ∧
      ∃ n', ProgressReachable n n' ∧ n'.goal = some Goal.cancelledTarget) := by
  dsimp only
  have hAdv : advance n.state n.evidence = Step.switch := by
    rcases n with ⟨⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩, e, g⟩
    simp only at hGoal hPh hSel hConv hShift hStop hUnloaded hNoReselect hSup ⊢
    subst hGoal; subst hPh; subst hConv; subst hShift
    unfold supported at hSup
    cases hBase : baseFence e
    · simp [hBase] at hSup
    · have ⟨hL, hN, hP, hA⟩ := baseFence_elim hBase
      rcases hSel with rfl | rfl <;>
        cases init <;> cases cancelled <;> cases decision <;> simp_all [advance]
  have hStep : stepProgress n = some (Event.apply, {
      state := n.state,
      evidence := { n.evidence with definitions := true, loaded := true },
      goal := none }) := by
    unfold stepProgress
    rw [hGoal, hAdv]
    simp only [Option.isSome_none, Bool.false_eq_true, ↓reduceIte]
    unfold applyStep
    rcases hSel with hS | hS <;> simp [hPh, hS]
  have hInit : n.state.init = Init.established := by
    unfold supported at hSup
    dsimp only at hSup
    rw [hGoal, hPh] at hSup
    cases hBase : baseFence n.evidence
    · simp [hBase] at hSup
    · cases hI : n.state.init <;> simp [hBase, hI] at hSup <;> rfl
  refine ⟨hStep, ?_, ?_⟩
  · intro hCan
    have hP0 : uncancelledUpdateInv n = true := by
      simp [uncancelledUpdateInv, hGoal, hInit, hCan, hPh]
    have hPres : ∀ m ev m', supported m = true → m.goal = none →
        uncancelledUpdateInv m = true → stepProgress m = some (ev, m') →
        uncancelledUpdateInv m' = true :=
      fun m _ _ _ hGm hPm hSt => inv_of_stepPreserves (uncancelledUpdateInv_pres m hGm hPm) hSt
    rcases progress_reachable_of_invariant (fun m => uncancelledUpdateInv m = true)
        hPres (rank n) n (Nat.le_refl _) hSup hP0 with
      ⟨nf, hReach, _, hTerm, hPF⟩
    cases hG : nf.goal with
    | none => simp [hG] at hTerm
    | some g =>
      unfold uncancelledUpdateInv at hPF
      rw [hG] at hPF
      have hEq : g = Goal.updated := by simpa using hPF
      subst hEq
      exact ⟨nf, hReach, hG⟩
  · intro hCan
    have hClear : advance n.state { n.evidence with definitions := true, loaded := true } = Step.clearTarget := by
      rcases n with ⟨⟨phase, selected, conversion, shift, init, cancelled, pausePending, decision⟩, e, g⟩
      simp only at hGoal hPh hSel hConv hShift hStop hUnloaded hCan hNoReselect hSup ⊢
      subst hGoal; subst hPh; subst hConv; subst hShift; subst hCan
      unfold supported at hSup
      cases hBase : baseFence e
      · simp [hBase] at hSup
      · have ⟨hL, hN, hP, hA⟩ := baseFence_elim hBase
        rcases hSel with rfl | rfl <;> cases init <;> cases decision <;> simp_all [advance]
    have hSupReload : supported {
        state := n.state,
        evidence := { n.evidence with definitions := true, loaded := true },
        goal := none } = true := by
      rcases stepProgress_sound n hSup hGoal with ⟨ev2, n2, hStep2, hSup2, _⟩
      rw [hStep] at hStep2
      injection hStep2 with hPair
      have hEq : n2 = { state := n.state, evidence := { n.evidence with definitions := true, loaded := true }, goal := none } :=
        congrArg Prod.snd hPair.symm
      rw [← hEq]
      exact hSup2
    have hStep2 : stepProgress {
        state := n.state,
        evidence := { n.evidence with definitions := true, loaded := true },
        goal := none } = some (Event.apply, {
          state := { n.state with phase := Phase.none, shift := Shift.exact },
          evidence := { n.evidence with definitions := true, loaded := true },
          goal := some Goal.cancelledTarget }) := by
      unfold stepProgress
      simp only [Option.isSome_none, Bool.false_eq_true, ↓reduceIte, hClear]
      rfl
    exact ⟨hClear, _, ProgressReachable.step hSup hStep
      (ProgressReachable.step hSupReload hStep2 (ProgressReachable.refl _)), rfl⟩

end Agmi.Lifecycle
