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

-- The actual Rust accumulator replaces the previous assumption about the flattened suffix.
private theorem longest (cuts : Slice Std.Usize) :
    protocol.append_new_epochs_loop0 cuts 0#usize 0#usize ⦃ n =>
      ∀ j, j < n.val ↔ ∃ k ∈ cuts.val, j < k.val ⦄ := by
  unfold protocol.append_new_epochs_loop0
  apply loop.spec_decr_nat (measure := fun (_,i) => cuts.length - i.val)
    (inv := fun (n,i) => i.val ≤ cuts.length ∧
      ∀ j, j < n.val ↔ ∃ k ∈ cuts.val.take i.val, j < k.val)
  · intro ⟨n,i⟩ ⟨bound,prev⟩
    dsimp only at bound prev ⊢
    unfold protocol.append_new_epochs_loop0.body
    step as ⟨len,hl⟩
    by_cases lt : i < len
    · simp only [lt, ↓reduceIte]
      step as ⟨k,_,hk⟩
      have choice : (if k > n then ok k else ok n) ⦃ m => m.val = max k.val n.val ⦄ := by
        split <;> apply (WP.spec_ok _).mpr <;> scalar_tac
      step with choice as ⟨m,hm⟩
      step as ⟨next,hn⟩
      refine ⟨by scalar_tac, ?_, by scalar_tac⟩
      intro j
      rw [hn,List.take_succ_eq_append_getElem (show i.val < cuts.val.length by scalar_tac), ← hk]
      simp only [List.mem_append,List.mem_singleton]
      simp only [or_and_right, exists_or, exists_eq_left]
      rw [← prev]; omega
    · simp only [lt, ↓reduceIte, WP.spec_ok]
      have eq : i.val = cuts.val.length := by scalar_tac
      simpa [eq] using prev
  · simp

private theorem collect (out : alloc.vec.Vec Std.U64) (epochs : Slice Std.U64) (start : Std.Usize)
    (cap : out.val.length + epochs.val.length ≤ Std.Usize.max) :
    protocol.append_new_epochs_loop1 out epochs start ⦃ result =>
      result.val = out.val ++ epochs.val.drop start.val ⦄ := by
  unfold protocol.append_new_epochs_loop1
  apply loop.spec_decr_nat (measure := fun (_,i) => epochs.length - i.val)
    (inv := fun (v,i) => v.val ++ epochs.val.drop i.val = out.val ++ epochs.val.drop start.val)
  · intro ⟨v,i⟩ inv
    dsimp only at inv ⊢
    unfold protocol.append_new_epochs_loop1.body
    step as ⟨len,hl⟩
    by_cases lt : i < len
    · simp only [lt, ↓reduceIte]
      step as ⟨k,_,hk⟩
      have inside : i.val < epochs.val.length := by scalar_tac
      rw [List.drop_eq_getElem_cons inside, ← hk] at inv
      have space : v.length + 1 ≤ Std.Usize.max := by
        have h := congrArg List.length inv
        simp only [List.length_append,List.length_cons,List.length_drop] at h
        simp only [Slice.length]; omega
      step as ⟨v',_,hv⟩
      step as ⟨next,hn⟩
      exact ⟨by simpa [hv,hn] using inv,by scalar_tac⟩
    · simp only [lt, ↓reduceIte, WP.spec_ok]
      simpa [List.drop_eq_nil_of_le (show epochs.val.length ≤ i.val by scalar_tac)] using inv
  · rfl

structure File where
  current : Blob
  parents : List (Comparison current)
  epoch : Buffer → Std.U64
  epochs : Slice Std.U64
  cuts : Slice Std.Usize
  parsed : epochs.val = current.map epoch
  compared : cuts.val = parents.map (fun c => c.count)

def File.newEpochs (f : File) := (f.current.drop (firstNew f.parents)).map f.epoch

theorem appended (f : File) (out : alloc.vec.Vec Std.U64)
    (cap : out.val.length + f.epochs.val.length ≤ Std.Usize.max) :
    protocol.append_new_epochs out f.epochs f.cuts ⦃ r => r.val = out.val ++ f.newEpochs ⦄ := by
  unfold protocol.append_new_epochs
  apply WP.spec_bind (longest f.cuts)
  intro n hn
  have h (j) : j < firstNew f.parents ↔ ∃ k ∈ f.cuts.val, j < k.val := by
    rw [f.compared]
    generalize f.parents = cs
    induction cs with
    | nil => simp [firstNew]
    | cons c cs ih =>
      change j < max c.count.val (firstNew cs) ↔ _
      rw [List.map_cons]
      simp only [List.mem_cons, or_and_right, exists_or, exists_eq_left]
      rw [← ih]; omega
  have eq : n.val = firstNew f.parents := by
    have a := (hn n.val).trans (h n.val).symm
    have b := (hn (firstNew f.parents)).trans (h (firstNew f.parents)).symm
    omega
  apply WP.spec_mono (collect out f.epochs n cap)
  intro r hr
  simpa [eq, f.parsed, File.newEpochs, List.map_drop] using hr

-- Each step is a successful extracted append. A file with no new blocks is a no-op.
inductive Batch : List File → alloc.vec.Vec Std.U64 → Prop where
  | empty {out : alloc.vec.Vec Std.U64} : out.val = [] → Batch [] out
  | add {fs out next} (f : File) : Batch fs out →
      out.val.length + f.epochs.val.length ≤ Std.Usize.max →
      protocol.append_new_epochs out f.epochs f.cuts = ok next → Batch (fs ++ [f]) next

theorem flattened {fs out} (batch : Batch fs out) : out.val = fs.flatMap File.newEpochs := by
  induction batch with
  | empty h => exact h
  | add f _ cap call ih =>
    have h := appended f _ cap
    rw [call, WP.spec_ok] at h
    simp [h, ih]

-- No assumed membership of an introduced epoch in the flattened guard input.
theorem post_removal {files out} (batch : Batch files out) (f : File) (member : f ∈ files)
    (required sealedEpoch msg : Std.U64) (hasMsg : Bool)
    (accepted : protocol.verify_outgoing_epochs_decision required sealedEpoch hasMsg msg out =
      ok (core.result.Result.Ok ())) (removed : Nat) (adopted : removed ≤ required.val)
    (i : Nat) (block : Buffer) (atIndex : f.current[i]? = some block)
    (introduced : ¬Inherited f.current f.parents i) : removed ≤ (f.epoch block).val := by
  have valid := verify_outgoing_epochs_decision_soundness required sealedEpoch hasMsg msg out
  rw [accepted, WP.spec_ok] at valid
  have cut := Nat.le_of_not_lt (mt (inherited_iff f.current f.parents i).mp introduced)
  have mem : f.epoch block ∈ out.val := by
    rw [flattened batch]
    refine List.mem_flatMap.mpr ⟨f, member, List.mem_map.mpr ⟨block, ?_, rfl⟩⟩
    refine List.mem_iff_getElem?.mpr ⟨i - firstNew f.parents, ?_⟩
    rw [List.getElem?_drop, Nat.add_sub_of_le cut, atIndex]
  obtain ⟨k,hk,eq⟩ := List.mem_iff_getElem.mp mem
  rw [← eq]
  exact Nat.le_trans adopted ((valid.mp rfl).2.2 k hk)

structure Site (removed : Nat) where
  file : File
  files : List File
  member : file ∈ files
  required : Std.U64
  sealedEpoch : Std.U64
  msg : Std.U64
  hasMsg : Bool
  epochs : alloc.vec.Vec Std.U64
  batch : Batch files epochs
  accepted : protocol.verify_outgoing_epochs_decision required sealedEpoch hasMsg msg epochs =
      ok (core.result.Result.Ok ())
  adopted : removed ≤ required.val
  i : Nat
  block : Buffer
  position : file.current[i]? = some block
  left : Bytes
  right : Bytes
  sameLeakage : left.length = right.length
  historical : Inherited file.current file.parents i → left = right

-- Difference of acceptance counts on a common finite random-tape space. Divide both
-- sides by its size for probabilities. The single-change bound is an explicit premise.
def Close (x y bound : Nat) := x ≤ y + bound ∧ y ≤ x + bound

theorem hybrid (removed budget : Nat) (experiment : List (Nat × Bytes) → Nat)
    (single : ∀ before after e (a b : Bytes), removed ≤ e → a.length = b.length →
      Close (experiment (before ++ (e,a) :: after)) (experiment (before ++ (e,b) :: after)) budget)
    (xs : List (Site removed)) (before : List (Nat × Bytes)) :
    Close (experiment (before ++ xs.map (fun s => ((s.file.epoch s.block).val,s.left))))
          (experiment (before ++ xs.map (fun s => ((s.file.epoch s.block).val,s.right))))
          (xs.length * budget) := by
  induction xs generalizing before with
  | nil => simp [Close]
  | cons s tail ih =>
    let e := (s.file.epoch s.block).val
    let after := tail.map (fun t => ((t.file.epoch t.block).val,t.left))
    have first : Close (experiment (before ++ (e,s.left) :: after))
        (experiment (before ++ (e,s.right) :: after)) budget := by
      by_cases old : Inherited s.file.current s.file.parents s.i
      · simp [s.historical old, Close]
      exact single before after e _ _ (post_removal s.batch s.file s.member s.required
        s.sealedEpoch s.msg s.hasMsg s.accepted removed s.adopted s.i
        s.block s.position old) s.sameLeakage
    have rest := ih (before ++ [(e,s.right)])
    simp only [Close, List.map_cons, List.length_cons, Nat.succ_mul, List.append_assoc,
      List.singleton_append, after, e] at first rest ⊢
    omega

end Freshness
