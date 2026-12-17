module
public import MlsgitTcb.Verification.Radix
@[expose] public section
open CoreModels Aeneas Aeneas.Std

namespace Roster

-- A query asks for an exact (member, credential) pair. Routing only uses the member.
abbrev State := Nat → Option Nat
structure Edit where
  id : Nat
  value : Option Nat

def replay (start : State) (ops : Nat → Edit) : Nat → State
  | 0 => start
  | n+1 => fun i => if i = (ops n).id then (ops n).value else replay start ops n i

-- Any prefix after a checked join or authenticated restart. The MLS adapter checks
-- the target of the single proposal and that the committer path hides no second edit.
theorem all_epochs {D : Type} (start : State) (ops : Nat → Edit) (mls : Nat → State)
    (limit : Nat) (initial : mls 0 = start)
    (target : ∀ n, n < limit → mls (n+1) (ops n).id = (ops n).value)
    (others : ∀ n, n < limit → ∀ i, i ≠ (ops n).id → mls (n+1) i = mls n i)
    (roots : Nat → D) (digest : Radix.Page D (Nat × Nat) → D) (route : Nat → Nat → Bool)
    (used : Radix.Page D (Nat × Nat) → Prop)
    (binding : ∀ x y, used x → used y → digest x = digest y → x = y)
    (built : ∀ n, n ≤ limit → ∀ i k, ∃ answer cost,
      Radix.Read digest (fun p => route p.1) used (i,k) (roots n) 0#usize answer cost ∧
      (answer = true ↔ replay start ops n i = some k)) :
    ∀ n, n ≤ limit → ∀ i k answer cost,
      Radix.Read digest (fun p => route p.1) used (i,k) (roots n) 0#usize answer cost →
      (answer = true ↔ mls n i = some k) ∧ cost ≤ 256 := by
  have same : ∀ n, n ≤ limit → replay start ops n = mls n := by
    intro n bound
    induction n with
    | zero => exact initial.symm
    | succ n ih =>
      funext i
      by_cases eq : i = (ops n).id
      · subst i; simpa [replay] using (target n bound).symm
      · simp [replay, eq, ih (by omega), others n bound i eq]
  intro n bound i k answer cost read
  obtain ⟨v, _, good, spec⟩ := built n bound i k
  rw [Radix.same_answer binding good read, same n bound] at spec
  exact ⟨spec, by simpa using Radix.bounded read (by simp)⟩

end Roster
