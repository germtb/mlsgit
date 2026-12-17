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

def applyEdit (s : State) (e : Edit) : State := fun i => if i = e.id then e.value else s i

def replay (start : State) (ops : Nat → List Edit) : Nat → State
  | 0 => start
  | n+1 => (ops n).foldl applyEdit (replay start ops n)

private theorem untouched (ops : List Edit) (i : Nat) (absent : i ∉ ops.map Edit.id) (s : State) :
    ops.foldl applyEdit s i = s i := by
  induction ops generalizing s with
  | nil => rfl
  | cons e rest ih =>
    simp only [List.map, List.mem_cons, not_or] at absent
    rw [List.foldl_cons, ih absent.2]
    simp [applyEdit, absent.1]

private theorem touched (ops : List Edit) (e : Edit) (mem : e ∈ ops)
    (unique : (ops.map Edit.id).Nodup) (s : State) : ops.foldl applyEdit s e.id = e.value := by
  induction ops generalizing s with
  | nil => simp at mem
  | cons a rest ih =>
    simp only [List.map, List.nodup_cons] at unique
    rw [List.foldl_cons]
    rcases List.mem_cons.mp mem with eq | tail
    · subst a; rw [untouched rest e.id unique.1]; simp [applyEdit]
    · exact ih tail unique.2 _

-- The signed order need not be the OpenMLS order. Only complete batches are visible.
theorem all_epochs {D : Type} (start : State) (ops staged : Nat → List Edit) (mls : Nat → State)
    (limit : Nat) (initial : mls 0 = start)
    (unique : ∀ n, n < limit → ((ops n).map Edit.id).Nodup)
    (complete : ∀ n, n < limit → (ops n).Perm (staged n))
    (target : ∀ n, n < limit → ∀ e ∈ staged n, mls (n+1) e.id = e.value)
    (others : ∀ n, n < limit → ∀ i, i ∉ (staged n).map Edit.id → mls (n+1) i = mls n i)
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
      rw [replay, ih (by omega)]
      by_cases mem : i ∈ (ops n).map Edit.id
      · obtain ⟨e,he,rfl⟩ := List.mem_map.mp mem
        rw [touched _ e he (unique n bound), target n bound e ((complete n bound).mem_iff.mp he)]
      · have absent := mt ((complete n bound).map Edit.id).mem_iff.mpr mem
        rw [untouched _ i mem, others n bound i absent]
  intro n bound i k answer cost read
  obtain ⟨v, _, good, spec⟩ := built n bound i k
  rw [Radix.same_answer binding good read, same n bound] at spec
  exact ⟨spec, by simpa using Radix.bounded read (by simp)⟩

end Roster
