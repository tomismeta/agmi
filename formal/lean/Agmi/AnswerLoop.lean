namespace Agmi.AnswerLoop

abbrev U64 := Fin (2 ^ 64)

def u64Bound : Nat := 2 ^ 64

def u64AddChecked (a b : U64) : Option U64 :=
  let s := a.val + b.val
  if h : s < u64Bound then
    some ⟨s, h⟩
  else
    none

def u64SubChecked (a b : U64) : Option U64 :=
  if _h : b.val ≤ a.val then
    some ⟨a.val - b.val, Nat.lt_of_le_of_lt (Nat.sub_le _ _) a.isLt⟩
  else
    none

def boolToU64 (b : Bool) : U64 :=
  if b then ⟨1, by decide⟩ else ⟨0, by decide⟩

structure Allowance where
  approved : U64
  spent : U64
  deriving DecidableEq, Repr

def approve (a : Allowance) (loopMax : U64) (comparison : Bool) : Bool :=
  match u64AddChecked loopMax (boolToU64 comparison), u64SubChecked a.approved a.spent with
  | some planned, some remaining => decide (planned.val ≤ remaining.val)
  | _, _ => false

def debit (a : Allowance) : Option Allowance :=
  if h : a.spent.val < a.approved.val then
    some {
      approved := a.approved
      spent := ⟨a.spent.val + 1, Nat.lt_of_le_of_lt (Nat.succ_le_of_lt h) a.approved.isLt⟩
    }
  else
    none

def debitTrace (a : Allowance) (steps : List Bool) : Option Allowance :=
  match steps with
  | [] => some a
  | charge :: rest =>
    if charge then
      match debit a with
      | some next => debitTrace next rest
      | none => none
    else
      debitTrace a rest

theorem allowance_includes_comparison
    (a : Allowance) (loopMax : U64)
    (h : approve a loopMax true = true) :
    a.spent.val ≤ a.approved.val ∧
    loopMax.val + 1 ≤ a.approved.val - a.spent.val ∧
    approve a loopMax false = true := by
  unfold approve u64AddChecked u64SubChecked boolToU64 at h ⊢
  by_cases hAdd : loopMax.val + 1 < u64Bound
  · by_cases hSub : a.spent.val ≤ a.approved.val
    · simp only [↓reduceIte, hAdd, hSub, ↓reduceDIte] at h
      have hLe : loopMax.val + 1 ≤ a.approved.val - a.spent.val := of_decide_eq_true h
      have hAddZero : loopMax.val + 0 < u64Bound := by omega
      refine ⟨hSub, hLe, ?_⟩
      simp only [Bool.false_eq_true, ↓reduceIte, hAddZero, hSub, ↓reduceDIte]
      exact decide_eq_true (by omega)
    · simp only [↓reduceIte, hAdd, hSub, ↓reduceDIte] at h
      cases h
  · simp only [↓reduceIte, hAdd, ↓reduceDIte] at h
    cases h

theorem debit_step_bounded
    (a next : Allowance)
    (h : debit a = some next) :
    next.approved = a.approved ∧
    next.spent.val = a.spent.val + 1 ∧
    next.spent.val ≤ next.approved.val := by
  unfold debit at h
  split at h
  · rename_i hLt
    injection h with hEq
    subst hEq
    refine ⟨rfl, rfl, Nat.succ_le_of_lt hLt⟩
  · cases h

theorem debit_trace_bounded
    (steps : List Bool) (a final : Allowance)
    (hInit : a.spent.val ≤ a.approved.val)
    (hTrace : debitTrace a steps = some final) :
    final.approved = a.approved ∧
    final.spent.val ≤ final.approved.val ∧
    final.spent.val = a.spent.val + (steps.filter id).length := by
  induction steps generalizing a with
  | nil =>
    simp only [debitTrace] at hTrace
    injection hTrace with hEq
    subst hEq
    simp [hInit]
  | cons charge rest ih =>
    cases charge with
    | false =>
      simp only [debitTrace, Bool.false_eq_true, ↓reduceIte] at hTrace
      have ⟨hApp, hBound, hLen⟩ := ih a hInit hTrace
      refine ⟨hApp, hBound, ?_⟩
      simp [List.filter, hLen]
    | true =>
      simp only [debitTrace, ↓reduceIte] at hTrace
      cases hDeb : debit a with
      | none =>
        rw [hDeb] at hTrace
        cases hTrace
      | some next =>
        rw [hDeb] at hTrace
        have ⟨hNApp, hNSpent, hNBound⟩ := debit_step_bounded a next hDeb
        have ⟨hApp, hBound, hLen⟩ := ih next hNBound hTrace
        refine ⟨hApp.trans hNApp, hBound, ?_⟩
        simp only [List.filter, id_eq, List.length_cons]
        omega

end Agmi.AnswerLoop
