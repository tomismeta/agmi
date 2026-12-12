namespace Agmi.Reconciliation

abbrev U8 := Fin 256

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

end Agmi.Reconciliation
