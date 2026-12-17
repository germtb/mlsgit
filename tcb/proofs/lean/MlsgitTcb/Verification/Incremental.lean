module
public import MlsgitTcb.Verification.Point
public import MlsgitTcb.Verification.Preservation
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb Preservation MerklePoint

namespace Incremental

-- The production address calculation uses machine integers, including at the last odd slot.
theorem addresses (n i : Std.Usize) :
    protocol.merkle_step n i ⦃ r => match r with
    | .None => n.val ≤ 1 ∨ n.val ≤ i.val
    | .Some (l,r,p) => p.val = i.val / 2 ∧ l.val < n.val ∧ r.val < n.val ∧
      (∀ (H : Type) (xs : Layer H), (xs l.val, xs r.val) = inputs n.val xs p.val) ⦄ := by
  unfold protocol.merkle_step
  split
  · simp only [WP.spec_ok]; left; scalar_tac
  split
  · simp only [WP.spec_ok]; right; scalar_tac
  step as ⟨p,hp⟩
  step as ⟨l,hl⟩
  step as ⟨r,hr⟩
  split <;> simp only [WP.spec_ok] <;> refine ⟨by scalar_tac, by scalar_tac, by scalar_tac, ?_⟩ <;>
    intro H xs <;> unfold inputs <;> split <;> congr 2 <;> scalar_tac

theorem skip (now old base : Buffer) :
    protocol.untouched now old base ⦃ r => r = true ↔ now.val = old.val ∧ now.val = base.val ⦄ := by
  unfold protocol.untouched
  apply WP.spec_bind (same now old)
  intro a ha
  apply WP.spec_bind (same now base)
  intro b hb
  cases a <;> cases b <;> simp_all

variable {V H : Type}

-- Trace of the actual index decisions on one path. Table reads and writes are the adapter.
inductive Path (node : H → H → H) : Nat → Nat → H → List (Layer H) → List (Layer H) → Nat → Prop where
  | root {n i : Std.Usize} {xs : Layer H} {v} : i.val < n.val →
      protocol.merkle_step n i = ok .None →
      Path node n.val i.val v [xs] [Function.update xs i.val v] 0
  | step {n i l r p : Std.Usize} {v} {xs : Layer H} {rest out k} :
      protocol.merkle_step n i = ok (.Some (l,r,p)) →
      Path node ((n.val+1)/2) p.val
        (node (Function.update xs i.val v l.val) (Function.update xs i.val v r.val)) rest out k →
      Path node n.val i.val v (xs :: rest) (Function.update xs i.val v :: out) (k+1)

private theorem path_model {node : H → H → H} {n i v layers result k}
    (run : Path node n i v layers result k) : replace node n i v layers = (result,k) := by
  induction run with
  | @root n i xs v live call =>
    have h := addresses n i
    rw [call,WP.spec_ok] at h
    have small : n.val ≤ 1 := by omega
    simp [replace,small]
  | @step n i l r p v xs rest out k call _ ih =>
    have h := addresses n i
    rw [call,WP.spec_ok] at h
    obtain ⟨index,_,_,pair⟩ := h
    have big : ¬n.val ≤ 1 := by
      intro le
      have le' : n ≤ 1#usize := by scalar_tac
      simp [protocol.merkle_step,le'] at call
    have eq := congrArg (fun x => node x.1 x.2) (pair H (Function.update xs i.val v))
    change node _ _ = parent node n.val (Function.update xs i.val v) p.val at eq
    rw [eq,index] at ih
    simp only [replace,big,↓reduceIte,ih]

inductive Paths (node : H → H → H) (n : Nat) :
    List (Layer H) → List (Nat × H) → List (Layer H) → Nat → Prop where
  | stop {t} : Paths node n t [] t 0
  | more {t i v mid k edits out j} : Path node n i v t mid k → Paths node n mid edits out j →
      Paths node n t ((i,v) :: edits) out (k+j)

theorem paths_model {node : H → H → H} {n layers edits result k}
    (run : Paths node n layers edits result k) : replay node n layers edits = (result,k) := by
  induction run with
  | stop => rfl
  | more p _ ih => simp [replay,path_model p,ih]

-- A skipped rank may be under a whole skipped directory. Equal OIDs must resolve
-- to the same leaf at the same relative path in this immutable Git snapshot.
def Omitted (now old : V) (parents : List V) := ∃ base ∈ parents, ∃ a b c : Buffer,
  protocol.untouched a b c = ok true ∧ (a.val = b.val → now = old) ∧ (a.val = c.val → now = base)

private theorem omitted {x y : V} {parents} (h : Omitted x y parents) : x = y ∧ x ∈ parents := by
  obtain ⟨base,mem,a,b,c,call,h₁,h₂⟩ := h
  have check := skip a b c
  rw [call,WP.spec_ok] at check
  exact ⟨h₁ (check.mp rfl).1,by rw [h₂ (check.mp rfl).2]; exact mem⟩

private theorem patch (slots : List Nat) (now old : Layer H) (j : Nat) :
    (slots.map (fun i => (i,now i))).foldl (fun s e => Function.update s e.1 e.2) old j =
      if j ∈ slots then now j else old j := by
  induction slots generalizing old with
  | nil => simp
  | cons i rest ih =>
    simp only [List.map_cons,List.foldl_cons,ih]
    by_cases eq : j = i <;> simp [eq]

-- One snapshot may be unrelated to the commit's parent. Omitted slots must satisfy
-- both tests, not just one. Git enumeration, rank alignment and coverage are adapter contracts.
theorem replay_iff_full (node : H → H → H) (leaf : Nat → V → H)
    (valid : Nat → V → Prop) (fresh : Nat → V → List V → Prop)
    (high : V → Nat) (before after : Nat) (n : Nat) (old now : Nat → V) (base : Nat → List V) (slots : List Nat)
    (verified : ∀ i < n, valid i (old i) ∧ high (old i) ≤ before)
    (ceiling : before ≤ after) (inherited : ∀ i v ps, v ∈ ps → fresh i v ps)
    (live : ∀ i ∈ slots, i < n)
    (covered : ∀ i < n, i ∉ slots → Omitted (now i) (old i) (base i))
    {result k} (run : Paths node n (build node n (fun i => leaf i (old i)))
      (slots.map (fun i => (i,leaf i (now i)))) result k) :
    let prev := fun i => leaf i (old i)
    let next := fun i => leaf i (now i)
    let allowed := fun i => valid i (now i) ∧ high (now i) ≤ after ∧ fresh i (now i) (base i)
    (result,k) =
      (build node n (fun i => if i < n then next i else prev i), slots.length * Nat.clog 2 n) ∧
    ((∀ i ∈ slots, allowed i) ↔ ∀ i < n, allowed i) := by
  intro prev next allowed
  constructor
  · rw [← paths_model run]
    change replay node n (build node n prev) (slots.map (fun i => (i,next i))) = _
    rw [updates, List.length_map]
    · have same : (slots.map (fun i => (i,next i))).foldl (fun s e => Function.update s e.1 e.2) prev =
          (fun i => if i < n then next i else prev i) := by
        funext i
        rw [patch]
        by_cases mem : i ∈ slots
        · simp [mem,live i mem]
        by_cases lt : i < n
        · simp [mem,lt,prev,next,(omitted (covered i lt mem)).1]
        · simp [mem,lt]
      rw [same]
    · intro e he
      obtain ⟨i,hi,rfl⟩ := List.mem_map.mp he
      exact live i hi
  · refine ⟨?_,fun h i hi => h i (live i hi)⟩
    intro h i lt
    by_cases mem : i ∈ slots
    · exact h i mem
    obtain ⟨a,b⟩ := omitted (covered i lt mem)
    obtain ⟨ok,epoch⟩ := verified i lt
    unfold allowed
    exact ⟨by rw [a]; exact ok,by rw [a]; exact Nat.le_trans epoch ceiling,inherited _ _ _ b⟩

-- With layout churn, positions no longer align. Keys include kind, mode and full path.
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
