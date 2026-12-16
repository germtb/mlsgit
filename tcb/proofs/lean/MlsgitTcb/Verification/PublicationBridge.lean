module
public import MlsgitTcb.Verification.Publication
public import MlsgitTcb.Verification.ProofObligations
public section
namespace Publication
variable {Signed : List Entry → Oid → Entry → Prop} {p : List Entry} {s : State}
-- Bridge a successful extracted CAS to a Run step. Hash reflection, verified signatures,
-- roster derivation and the epoch successor check are obligations of the Git/MLS adapter.
open Aeneas Aeneas.Std RustM mlsgit_tcb
abbrev Digest := Array Std.U8 32#usize

theorem admitted_write {tail : List Entry} {u : State} {e : Entry} {branchRef : Ref}
    {old new : Option Oid} (write : e.op = .write branchRef old new)
    (hash : Option Oid → Digest) (reflects : (hash old).val = (hash (s.heads branchRef)).val → old = s.heads branchRef)
    (parent expected epoch actual : Digest) (authorized : Bool)
    (auth : authorized = true → parent.val = expected.val → epoch.val = actual.val →
      Signed p s.epoch e ∧ e.signer ∈ s.active ∧ e.signer ∉ s.retired)
    (accepted : protocol.publication_step parent expected epoch actual (hash old)
      (hash (s.heads branchRef)) (hash new) authorized = ok true)
    (after : Run Signed (p ++ [e]) {s with heads := Function.update s.heads branchRef new} tail u) :
    Run Signed p s (e :: tail) u := by
  have spec := MlsgitTcb.Verification.publication_step_spec parent expected epoch actual
    (hash old) (hash (s.heads branchRef)) (hash new) authorized
  rw [accepted, WP.spec_ok] at spec
  obtain ⟨okAuth, hp, he, ho, hn⟩ := spec.mp rfl
  obtain ⟨signed, live, valid⟩ := auth okAuth hp he
  have same := (reflects ho).symm
  have changed : old ≠ new := by intro eq; exact hn (by rw [eq])
  exact .step signed live valid (by rw [write]; simp [advance, same, changed]) after

theorem admitted_membership {tail : List Entry} {u : State} {e : Entry} {next : Oid}
    {members : List Key} (change : e.op = .membership next members)
    (hash : Oid → Digest) (parent expected : Digest) (authorized : Bool)
    (roster : ∀ k ∈ members, k ∉ s.retired)
    (auth : authorized = true → parent.val = expected.val →
      Signed p s.epoch e ∧ e.signer ∈ s.active ∧ e.signer ∉ s.retired)
    (accepted : protocol.publication_step parent expected (hash s.epoch) (hash s.epoch)
      (hash s.epoch) (hash s.epoch) (hash next) authorized = ok true)
    (after : Run Signed (p ++ [e]) {s with epoch := next, active := members, retired := s.retired ++ s.active.filter (fun k => k ∉ members)} tail u) :
    Run Signed p s (e :: tail) u := by
  have spec := MlsgitTcb.Verification.publication_step_spec parent expected (hash s.epoch)
    (hash s.epoch) (hash s.epoch) (hash s.epoch) (hash next) authorized
  rw [accepted, WP.spec_ok] at spec
  obtain ⟨okAuth, hp, _, _, hn⟩ := spec.mp rfl
  obtain ⟨signed, live, valid⟩ := auth okAuth hp
  have changed : next ≠ s.epoch := by intro eq; exact hn (by rw [eq])
  exact .step signed live valid (by rw [change]; simp [advance, changed]; exact roster) after

-- Successful calls of the extracted Rust merger. A step records the actual result, not an ideal union.
inductive Journal : List Bool → List (List Bool) → List Bool → Prop where
  | stop {m} : Journal m [] m
  | step {a b : Slice Bool} {out : CoreModels.alloc.vec.Vec Bool} {rest last}
      (merged : protocol.merge_decryptable_epochs a b = ok out)
      (tail : Journal out.val rest last) : Journal a.val (b.val :: rest) last

private theorem kept {a b : List Bool} {i : Nat} (len : a.length ≤ b.length)
    (preserve : ∀ (j : Nat) (ha : j < a.length) (hb : j < b.length),
      a[j]'ha = true → b[j]'hb = true) (known : a.getD i false = true) :
    b.getD i false = true := by
  by_cases ha : i < a.length
  · have hb := Nat.lt_of_lt_of_le ha len
    simp only [List.getD, List.getElem?_eq_getElem ha, Option.getD_some] at known
    simpa [List.getD, hb] using preserve i ha hb known
  · simp [List.getD, List.getElem?_eq_none (Nat.le_of_not_lt ha)] at known

theorem multi_step_sync_decryption_monotonicity {start last : List Bool} {steps : List (List Bool)}
    (run : Journal start steps last) (i : Nat)
    (known : start.getD i false = true ∨ ∃ m ∈ steps, m.getD i false = true) :
    last.getD i false = true := by
  induction run with
  | stop => simpa using known
  | @step a b out rest last merged tail ih =>
    have spec := MlsgitTcb.Verification.decryption_monotonicity a b
    rw [merged, WP.spec_ok] at spec
    obtain ⟨len, left, right⟩ := spec
    apply ih
    rcases known with old | ⟨m, hm, h⟩
    · exact Or.inl (kept (len.symm ▸ Nat.le_max_left a.length b.length) left old)
    · rcases List.mem_cons.mp hm with rfl | later
      · exact Or.inl (kept (len.symm ▸ Nat.le_max_right a.length b.length) right h)
      · exact Or.inr ⟨m, later, h⟩

-- A published revision and ALL epochs needed by its deltas survive arbitrary later
-- publications and journal steps. Assumes retained objects and durable, verified mask inputs.
theorem historical_coverage {a b : List Entry} {u : State} {branch : Ref} {id : Oid}
    {start last : List Bool} {steps : List (List Bool)} (needed : List Nat)
    (initial : s.heads branch = none) (prefixRun : Run Signed p s a u)
    (tip : u.heads branch = some id)
    (journal : Journal start steps last)
    (known : ∀ i ∈ needed, start.getD i false = true ∨ ∃ m ∈ steps, m.getD i false = true) :
    id ∈ roots (a ++ b) ∧ ∀ i ∈ needed, last.getD i false = true := by
  refine ⟨?_, fun i hi => multi_step_sync_decryption_monotonicity journal i (known i hi)⟩
  exact (retains_historical_tip (b := b) prefixRun tip).resolve_left (by simp [initial])

end Publication
