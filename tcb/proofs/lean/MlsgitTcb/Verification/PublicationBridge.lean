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

end Publication
