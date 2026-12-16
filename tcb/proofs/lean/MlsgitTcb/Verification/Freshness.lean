module
public import MlsgitTcb.Verification.Preservation
public import MlsgitTcb.Verification.Import
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow mlsgit_tcb Preservation MlsgitTcb.Verification

namespace Freshness

-- A mismatch cuts off inheritance permanently, including subsequent equal blocks.
theorem prefix_spec (bits : Slice Bool) :
    protocol.common_prefix bits ⦃ n => ∀ i, i < n.val ↔ ∀ j ≤ i, bits.val[j]? = some true ⦄ := by
  unfold protocol.common_prefix protocol.common_prefix_loop
  apply loop.spec_decr_nat (measure := fun i => bits.length - i.val)
    (inv := fun i => i.val ≤ bits.length ∧ ∀ j < i.val, bits.val[j]? = some true)
  · intro i ⟨bound, prior⟩
    unfold protocol.common_prefix_loop.body
    step as ⟨l, hl⟩
    have stop (h : bits.val[i.val]? ≠ some true) :
        ∀ k, k < i.val ↔ ∀ j ≤ k, bits.val[j]? = some true := by
      intro k
      exact ⟨fun lt j le => prior j (by omega), fun ok => by_contra fun no => h (ok _ (by omega))⟩
    by_cases lt : i < l
    · simp only [lt, ↓reduceIte]
      step as ⟨b,_,hb⟩
      have atI : bits.val[i.val]? = some b := by rw [hb, List.getElem?_eq_getElem (by scalar_tac)]
      cases b with
      | false => exact (WP.spec_ok _).mpr (stop (by simp [atI]))
      | true =>
        simp only [↓reduceIte]
        step as ⟨k,hk⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        intro j hj
        by_cases eq : j = i.val
        · exact eq.symm ▸ atI
        · exact prior j (by omega)
    · simp only [lt, ↓reduceIte, WP.spec_ok]
      exact stop (by rw [List.getElem?_eq_none (by scalar_tac)]; simp)
  · simp

abbrev Blob := List Buffer

-- Index alignment is an adapter obligation. Byte equality and the cutoff are extracted Rust.
structure Comparison (current : Blob) where
  parent : Blob
  bits : Slice Bool
  count : Std.Usize
  size : bits.length = min current.length parent.length
  compared : ∀ j (hj : j < bits.val.length),
    protocol.same_bytes (current[j]'(by have := size; simp [Slice.length] at this; omega))
      (parent[j]'(by have := size; simp [Slice.length] at this; omega)) = ok (bits.val[j])
  cutoff : protocol.common_prefix bits = ok count

def Inherited (current : Blob) (parents : List (Comparison current)) (i : Nat) :=
  ∃ c ∈ parents, ∀ j ≤ i, ∃ x y, current[j]? = some x ∧ c.parent[j]? = some y ∧ x.val = y.val

def firstNew {current : Blob} (parents : List (Comparison current)) : Nat :=
  parents.foldr (fun c n => max c.count.val n) 0

theorem inherited_iff (current : Blob) (parents : List (Comparison current)) (i : Nat) :
    i < firstNew parents ↔ Inherited current parents i := by
  have one (c : Comparison current) : i < c.count.val ↔
      ∀ j ≤ i, ∃ x y, current[j]? = some x ∧ c.parent[j]? = some y ∧ x.val = y.val := by
    have h := prefix_spec c.bits
    rw [c.cutoff, WP.spec_ok] at h
    rw [h i]
    apply forall_congr'; intro j
    apply forall_congr'; intro _
    have size := c.size
    simp only [Slice.length] at size
    by_cases lt : j < c.bits.val.length
    · have cmp := c.compared j lt
      have spec := same (current[j]'(by omega)) (c.parent[j]'(by omega))
      rw [cmp, WP.spec_ok] at spec
      simp [lt, List.getElem?_eq_getElem (show j < current.length by omega),
        List.getElem?_eq_getElem (show j < c.parent.length by omega), spec]
    · rw [List.getElem?_eq_none (by omega)]
      rcases (show current.length ≤ j ∨ c.parent.length ≤ j by omega) with h | h
      · simp [List.getElem?_eq_none h]
      · simp [List.getElem?_eq_none h]
  induction parents with
  | nil => simp [firstNew, Inherited]
  | cons c rest ih =>
    change i < max c.count.val (firstNew rest) ↔ _
    rw [show i < max c.count.val (firstNew rest) ↔ i < c.count.val ∨ i < firstNew rest by omega]
    refine Iff.trans (or_congr (one c) ih) ?_
    simp [Inherited]

-- The suffix passed to the production freshness guard covers every non-inherited block.
theorem post_removal (current : Blob) (parents : List (Comparison current))
    (epoch : Buffer → Std.U64) (required sealedEpoch msg : Std.U64) (hasMsg : Bool)
    (epochs : Slice Std.U64) (aligned : ∀ b ∈ current.drop (firstNew parents), epoch b ∈ epochs.val)
    (accepted : protocol.verify_outgoing_epochs_decision required sealedEpoch hasMsg msg epochs =
      ok (core.result.Result.Ok ())) (removed : Nat) (adopted : removed ≤ required.val)
    (i : Nat) (block : Buffer) (atIndex : current[i]? = some block)
    (introduced : ¬Inherited current parents i) : removed ≤ (epoch block).val := by
  have valid := verify_outgoing_epochs_decision_soundness required sealedEpoch hasMsg msg epochs
  rw [accepted, WP.spec_ok] at valid
  have cut := Nat.le_of_not_lt (mt (inherited_iff current parents i).mp introduced)
  have mem : epoch block ∈ epochs.val := by
    apply aligned block
    refine List.mem_iff_getElem?.mpr ⟨i - firstNew parents, ?_⟩
    rw [List.getElem?_drop, Nat.add_sub_of_le cut, atIndex]
  obtain ⟨k,hk,eq⟩ := List.mem_iff_getElem.mp mem
  rw [← eq]
  exact Nat.le_trans adopted ((valid.mp rfl).2.2 k hk)

-- A challenge site binds an actual block position to the extracted decisions for its file.
-- The caller supplies the flattened epoch list containing the file suffix.
structure Site (removed : Nat) where
  current : Blob
  parents : List (Comparison current)
  epoch : Buffer → Std.U64
  required : Std.U64
  sealedEpoch : Std.U64
  msg : Std.U64
  hasMsg : Bool
  epochs : Slice Std.U64
  aligned : ∀ b ∈ current.drop (firstNew parents), epoch b ∈ epochs.val
  accepted : protocol.verify_outgoing_epochs_decision required sealedEpoch hasMsg msg epochs =
      ok (core.result.Result.Ok ())
  adopted : removed ≤ required.val
  i : Nat
  block : Buffer
  position : current[i]? = some block
  left : Bytes
  right : Bytes
  sameLeakage : left.length = right.length
  historical : Inherited current parents i → left = right

-- Difference of acceptance counts on a common finite random-tape space. Divide both
-- sides by its size for probabilities. The single-change bound is an explicit premise.
def Close (x y bound : Nat) := x ≤ y + bound ∧ y ≤ x + bound

theorem hybrid (removed budget : Nat) (experiment : List (Nat × Bytes) → Nat)
    (single : ∀ before after e (a b : Bytes), removed ≤ e → a.length = b.length →
      Close (experiment (before ++ (e,a) :: after)) (experiment (before ++ (e,b) :: after)) budget)
    (xs : List (Site removed)) (before : List (Nat × Bytes)) :
    Close (experiment (before ++ xs.map (fun s => ((s.epoch s.block).val,s.left))))
          (experiment (before ++ xs.map (fun s => ((s.epoch s.block).val,s.right))))
          (xs.length * budget) := by
  induction xs generalizing before with
  | nil => simp [Close]
  | cons s tail ih =>
    let e := (s.epoch s.block).val
    let after := tail.map (fun t => ((t.epoch t.block).val,t.left))
    have first : Close (experiment (before ++ (e,s.left) :: after))
        (experiment (before ++ (e,s.right) :: after)) budget := by
      by_cases old : Inherited s.current s.parents s.i
      · simp [s.historical old, Close]
      exact single before after e _ _ (post_removal s.current s.parents s.epoch s.required
        s.sealedEpoch s.msg s.hasMsg s.epochs s.aligned s.accepted removed s.adopted s.i
        s.block s.position old) s.sameLeakage
    have rest := ih (before ++ [(e,s.right)])
    simp only [Close, List.map_cons, List.length_cons, Nat.succ_mul, List.append_assoc,
      List.singleton_append, after, e] at first rest ⊢
    omega

end Freshness
