module
public import MlsgitTcb.Verification.Preservation
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb Preservation

namespace Incremental

theorem skip (now old base : Buffer) :
    protocol.untouched now old base ⦃ r => r = true ↔ now.val = old.val ∧ now.val = base.val ⦄ := by
  unfold protocol.untouched
  apply WP.spec_bind (same now old)
  intro a ha
  apply WP.spec_bind (same now base)
  intro b hb
  cases a <;> cases b <;> simp_all

variable {V H : Type}

-- A skipped rank may be under a whole skipped directory. Equal OIDs must resolve
-- to the same leaf at the same relative path in this immutable Git snapshot.
def Omitted (now old : V) (parents : List V) := ∃ base ∈ parents, ∃ a b c : Buffer,
  protocol.untouched a b c = ok true ∧ (a.val = b.val → now = old) ∧ (a.val = c.val → now = base)

private theorem omitted {x y : V} {parents} (h : Omitted x y parents) : x = y ∧ x ∈ parents := by
  obtain ⟨base,mem,a,b,c,call,h₁,h₂⟩ := h
  have check := skip a b c
  rw [call,WP.spec_ok] at check
  exact ⟨h₁ (check.mp rfl).1,by rw [h₂ (check.mp rfl).2]; exact mem⟩

-- The authenticated map is keyed by path. Values include kind, mode and the content digest.
-- Overwrite the inspected positions, remove vanished keys and retain all other digests.
-- Equality of the entire keyed table implies equality under any deterministic sort/rebuild.
theorem rebuild_iff_full {K R : Type} (leaf : K → V → H) (rebuild : (K → Option H) → R)
    (valid : K → V → Prop) (fresh : K → V → List V → Prop) (high : V → Nat)
    (before after : Nat) (old now : K → Option V) (parents : K → List V)
    (cache : K → Option H) (changed removed : K → Bool)
    (exactCache : ∀ k, cache k = (old k).map (leaf k))
    (verified : ∀ k v, old k = some v → valid k v ∧ high v ≤ before)
    (ceiling : before ≤ after) (inherited : ∀ k v ps, v ∈ ps → fresh k v ps)
    (deleted : ∀ k, removed k = true ↔ old k ≠ none ∧ now k = none)
    (covered : ∀ k v, now k = some v → changed k = false →
      ∃ u, old k = some u ∧ Omitted v u (parents k)) :
    let full := fun k => (now k).map (leaf k)
    let patched := fun k => if removed k then none else if changed k then full k else cache k
    let allowed := fun k v => valid k v ∧ high v ≤ after ∧ fresh k v (parents k)
    patched = full ∧ rebuild patched = rebuild full ∧
      ((∀ k v, now k = some v → changed k = true → allowed k v) ↔
       ∀ k v, now k = some v → allowed k v) := by
  intro full patched allowed
  have eq : patched = full := by
    funext k
    unfold patched full
    cases h : now k with
    | none =>
      cases ho : old k <;> simp [deleted,h,exactCache,ho]
    | some v =>
      cases hc : changed k with
      | true => simp [deleted,h]
      | false =>
        obtain ⟨u,ho,skip⟩ := covered k v h hc
        simp [deleted,h,exactCache,ho,(omitted skip).1]
  refine ⟨eq, congrArg rebuild eq, ?_, fun all k v h _ => all k v h⟩
  intro check k v h
  cases hc : changed k with
  | true => exact check k v h hc
  | false =>
    obtain ⟨u,ho,skip⟩ := covered k v h hc
    obtain ⟨rfl,mem⟩ := omitted skip
    obtain ⟨ok,le⟩ := verified _ _ ho
    exact ⟨ok,Nat.le_trans le ceiling,inherited _ _ _ mem⟩

end Incremental
