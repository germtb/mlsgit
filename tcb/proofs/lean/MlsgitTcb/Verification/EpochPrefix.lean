module
public import MlsgitTcb.Verification.ProofObligations
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb MlsgitTcb.Verification

namespace EpochPrefix

-- One timeline per (member, signing key). Only arrivals after an absence need a lookup.
def Valid (t : Slice Bool) (n : Nat) :=
  ∀ a b c : Nat, a < b → b < c → c < n →
    t.val[a]? = some true → t.val[b]? = some false → t.val[c]? ≠ some true

def Arrival (t : Slice Bool) (c : Nat) :=
  0 < c ∧ t.val[c-1]? = some false ∧ t.val[c]? = some true

private theorem ok_eq (b : Bool) : (ok b = ok true) = (b = true) := by
  apply propext
  constructor
  · intro e
    have h : WP.spec (ok b) (fun x => x = true) := by rw [e,WP.spec_ok]
    rw [WP.spec_ok] at h
    exact h
  · exact congrArg ok

private theorem compressed (q : Slice Bool) (seen : Bool)
    (shape : q.val = [seen,false,true]) :
    protocol.validate_key_never_resurrected q = ok true ↔ seen ≠ true := by
  have spec := validate_key_never_resurrected_iff q
  obtain ⟨answer,run,correct⟩ := WP.spec_imp_exists spec
  rw [run, ok_eq answer, correct]
  simp only [Slice.length,shape,List.length_cons,List.length_nil]
  constructor
  · intro valid h
    exact valid 0 1 2 (by decide) (by decide) (by decide) (by simpa) rfl rfl
  · intro absent a b c ab bc bound ha
    have : a = 0 := by omega
    subst a
    exact False.elim (absent (by simpa using ha))

-- Compare actual extracted calls over arbitrarily long histories to compressed calls
-- on the suffix. `lookup` is the exact authenticated prefix union the new arrivals.
theorem retirement_iff_full (t : Slice Bool) (start : Nat) (prior : Valid t start)
    (q : Nat → Slice Bool) (seen : Nat → Bool)
    (shape : ∀ c, (q c).val = [seen c,false,true])
    (lookup : ∀ c, start ≤ c → c < t.length → Arrival t c →
      (seen c = true ↔ ∃ i < c, t.val[i]? = some true)) :
    (∀ c, start ≤ c → c < t.length → Arrival t c →
      protocol.validate_key_never_resurrected (q c) = ok true) ↔
      protocol.validate_key_never_resurrected t = ok true := by
  obtain ⟨answer,run,correct⟩ := WP.spec_imp_exists (validate_key_never_resurrected_iff t)
  rw [run, ok_eq answer, correct]
  constructor
  · intro accepted a b c ab bc bound ha hb hc
    induction c using Nat.strong_induction_on with
    | h c ih =>
      by_cases old : c < start
      · exact prior a b c ab bc old ha hb hc
      have size : c-1 < t.val.length := by simp only [Slice.length] at bound; omega
      cases e : t.val[c-1] with
      | false =>
        have new : Arrival t c := ⟨by omega, by rw [List.getElem?_eq_getElem size,e],hc⟩
        exact (compressed _ _ (shape c)).mp (accepted c (by omega) bound new)
          ((lookup c (by omega) bound new).mpr ⟨a,by omega,ha⟩)
      | true =>
        have last : t.val[c-1]? = some true := by rw [List.getElem?_eq_getElem size,e]
        by_cases h : b = c-1
        · rw [h,last] at hb; contradiction
        exact ih (c-1) (by omega) (by omega) (by omega) last
  · intro valid c h bound arrival
    apply (compressed _ _ (shape c)).mpr
    intro known
    obtain ⟨i,lt,hi⟩ := (lookup c h bound arrival).mp known
    obtain ⟨pos,gap,back⟩ := arrival
    by_cases eq : i = c-1
    · rw [eq,gap] at hi; contradiction
    exact valid i (c-1) c (by omega) (by omega) bound hi gap back

-- A suffix is rebased for the extracted loop only after decoding absolute epochs.
-- At the overlap we keep exactly the three predecessor hashes, not synthetic evidence.
abbrev Steps := Slice protocol.EpochStepData
abbrev Hash := Array Std.U8 32#usize

def row (s : Steps) (i : Nat) (h : i < s.length) := s.val[i]'(by simpa [Slice.length] using h)

def SameLink (x y : protocol.EpochStepData) :=
  x.oid_hash = y.oid_hash ∧ x.meta_hash = y.meta_hash ∧ x.auth_hash = y.auth_hash

theorem resume_sound (full suffix : Steps) (base : Nat) (genesis anchor : Hash)
    (size : full.length = base + suffix.length)
    (prior : ∀ j (hj : j < full.length), j ≤ base → ValidEpochChainAt full true genesis j hj)
    (links : ∀ i (hi : i < suffix.length),
      SameLink (row full (base+i) (by omega)) (row suffix i hi))
    (decoded : ∀ i (hi : i < suffix.length), 0 < i →
      let x := row full (base+i) (by omega)
      let y := row suffix i hi
      x.epoch.val = base + y.epoch.val ∧ x = {y with epoch := x.epoch}) :
    protocol.verify_epoch_chain_decision suffix true anchor ⦃ r =>
      ∀ tip, r = core.result.Result.Ok tip →
      base + tip.val + 1 = full.length ∧
      ∀ j (hj : j < full.length), ValidEpochChainAt full true genesis j hj ⦄ := by
  apply WP.spec_mono (verify_epoch_chain_decision_soundness suffix true anchor)
  intro r ok tip eq
  obtain ⟨pos,last,valid⟩ := ok tip eq
  refine ⟨by omega, ?_⟩
  intro j hj
  by_cases old : j ≤ base
  · exact prior j hj old
  obtain ⟨i,rfl⟩ := Nat.exists_eq_add_of_le (show base ≤ j by omega)
  have hi : i < suffix.length := by omega
  have hpos : i > 0 := by omega
  have good := valid i hi
  obtain ⟨number,fields⟩ := decoded i hi hpos
  obtain ⟨oid,mhash,auth⟩ := links (i-1) (by omega)
  unfold ValidEpochChainAt at good ⊢
  unfold row at number fields oid mhash auth
  dsimp only at good ⊢
  obtain ⟨tree,ep,member,sig,_,edge⟩ := good
  refine ⟨?_, by omega, ?_, ?_, by omega, ?_⟩
  · rw [fields]; exact tree
  · rw [fields]; exact member
  · rw [fields]; exact sig
  · intro _
    have shift : base + (i - 1) = base + i - 1 := by omega
    have same : full.val[base+i-1]'(by simp only [Slice.length] at hj; omega) =
        full.val[base+(i-1)]'(by simp only [Slice.length] at hj; omega) := by congr 1; exact shift.symm
    rw [fields,same,oid,mhash,auth]
    exact edge hpos

end EpochPrefix
