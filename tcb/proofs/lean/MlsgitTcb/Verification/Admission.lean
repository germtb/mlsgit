module
public import MlsgitTcb.Verification.NonBricking
public import MlsgitTcb.Verification.PublicationBridge
public import MlsgitTcb.Verification.Freshness
@[expose] public section

namespace Publication.Continuity
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb MlsgitTcb.Verification

-- Public replay only. A gate belongs to one exact candidate and authenticated
-- predecessor. Neither a failed read nor a private MLS outcome is a gate.
inductive Gate where
  | signer (group expected signer member : Preservation.Buffer) (verified membership : Bool)
      (target successor author : Preservation.Buffer)
  | transition (parent tip epoch current old prior next : Digest)
  | epoch (steps : Slice protocol.EpochStepData) (anchor : Digest)
  | tree (entries : Slice (Bool × Std.U8)) (epoch : Std.U64) (welcome : Bool)
  | roster (ids : Slice Digest)
  | retirement (timeline : Slice Bool)
  | firstSeal (sealEpoch live : Std.U64) (member currentSig oldSig : Bool)
  | freshness (required sealEpoch : Std.U64) (hasMsg : Bool) (msg : Std.U64) (blocks : Slice Std.U64)
  | block (w : Freshness.Wire) (path prev : Preservation.Buffer) (index floor : Std.U64) (last : Bool)

-- An inner Err is a completed protocol rejection. A failure of the outer RustM
-- computation is NOT such a verdict. The signer and transition gates are conjuncts.
def verdict {α : Type} (m : RustM (core.result.Result α Std.U8)) : RustM Bool := do
  let result ← m
  match result with
  | .Ok _ => ok true
  | .Err _ => ok false

def Gate.run : Gate → RustM Bool
  | .signer g expected k member sig membership dst successor author =>
      protocol.publication_evidence g expected k member sig membership dst successor author
  | .transition p tip e current old prior next =>
      protocol.publication_step p tip e current old prior next true
  | .epoch steps anchor => verdict (protocol.verify_epoch_chain_decision steps true anchor)
  | .tree rows e welcome => protocol.check_epoch_tree_canonical rows e welcome
  | .roster ids => protocol.validate_roster_unique ids
  | .retirement bits => protocol.validate_key_never_resurrected bits
  | .firstSeal e live member currentSig oldSig =>
      verdict (protocol.verify_commit_decision e live member currentSig oldSig false)
  | .freshness required sealEpoch hasMsg msg blocks =>
      verdict (protocol.verify_outgoing_epochs_decision required sealEpoch hasMsg msg blocks)
  | .block w path prev i floor last => do
      let result ← Freshness.check w path prev i floor last
      match result with
      | .Some _ => ok true
      | .None => ok false

-- The extracted predicates terminate with a decision on well-typed inputs. This
-- says nothing about getting those inputs from Git, a key store or a decoder.
private theorem total_of_spec {α : Type} {m : RustM α} {P : α → Prop}
    (h : WP.spec m P) : ∃ v, m = ok v := by
  obtain ⟨v,run,_⟩ := WP.spec_imp_exists h
  exact ⟨v,run⟩

private theorem verdict_total {α : Type} {m : RustM (core.result.Result α Std.U8)}
    {P : core.result.Result α Std.U8 → Prop} (h : WP.spec m P) : ∃ b, verdict m = ok b := by
  obtain ⟨v,run⟩ := total_of_spec h
  cases v <;> simp only [verdict,run,bind_ok] <;> exact ⟨_,rfl⟩

theorem Gate.total (g : Gate) : ∃ b, g.run = ok b := by
  cases g with
  | signer g expected k member sig membership dst successor author =>
    obtain ⟨_,a⟩ := total_of_spec (Preservation.same g expected)
    obtain ⟨_,b⟩ := total_of_spec (Preservation.same k member)
    obtain ⟨_,c⟩ := total_of_spec (Preservation.same dst successor)
    obtain ⟨_,d⟩ := total_of_spec (Preservation.same k author)
    simp only [Gate.run,protocol.publication_evidence,a,b,c,d,bind_ok]
    split_ifs <;> exact ⟨_,rfl⟩
  | transition p tip e current old prior next =>
    exact total_of_spec (publication_step_spec p tip e current old prior next true)
  | epoch steps anchor => exact verdict_total (verify_epoch_chain_decision_soundness steps true anchor)
  | tree rows e welcome => exact total_of_spec (check_epoch_tree_canonical_iff rows e welcome)
  | roster ids => exact total_of_spec (validate_roster_unique_soundness ids)
  | retirement bits => exact total_of_spec (validate_key_never_resurrected_iff bits)
  | firstSeal e live member currentSig oldSig =>
    exact verdict_total (verify_commit_decision_post_removal_and_pcs_unforgeability e live member currentSig oldSig false)
  | freshness required sealEpoch hasMsg msg blocks =>
    exact verdict_total (verify_outgoing_epochs_decision_soundness required sealEpoch hasMsg msg blocks)
  | block w path prev i floor last =>
    obtain ⟨checked,run⟩ := total_of_spec (Freshness.binding w path prev i floor last)
    cases checked <;> simp only [Gate.run,run,bind_ok] <;> exact ⟨_,rfl⟩

-- The adapter must bind the input bytes, roster, publication position, first-import
-- set and complete parent comparisons. `external` includes canonical parsing and
-- cryptographic checks outside extraction. This is a specification, not an error parser.
structure Rules where
  external : Evidence
  required : Log → Oid → Entry → Gate → Prop

def Rules.common (rules : Rules) : Evidence := fun p epoch e =>
  rules.external p epoch e ∧ ∀ g, rules.required p epoch e g → g.run = ok true

variable {R : Type} {rules : Rules} {localCheck : R → Evidence}
  {pin good : Log} {s u : State} {e : Entry}

-- `none` represents a possible structural pin, not an extra voter. Some readers
-- need additional evidence before they can proceed. Protect BOTH kinds of receipt.
def admission (rules : Rules) (localCheck : R → Evidence) : Option R → Evidence
  | none => rules.common
  | some r => fun p epoch item => rules.common p epoch item ∧ localCheck r p epoch item

def PublicFault (rules : Rules) (p : Log) (u : State) (e : Entry) :=
  e.signer ∉ u.active ∨ e.signer ∈ u.retired ∨ advance u e.op = none ∨ ¬ rules.common p u.epoch e

-- At the FIRST disputed link, allowing even one structural pin is enough to
-- rule out truncation. This semantic iff is not a procedure for proving a negation.
theorem cut_iff_public_fault
    (prior : ∀ v, Run (admission rules localCheck v) pin s good u) (tail : Log) :
    Safe (admission rules localCheck) pin s (good ++ e :: tail) good ↔
    PublicFault rules (pin ++ good) u e := by
  classical
  constructor
  · intro safe
    by_contra valid
    unfold PublicFault at valid
    push Not at valid
    obtain ⟨live,fresh,changes,common⟩ := valid
    obtain ⟨t,step⟩ := Option.ne_none_iff_exists'.mp changes
    have accepted : Valid (admission rules localCheck) pin s none (good ++ [e]) :=
      ⟨t,join_run (prior none) (.step common live fresh step .stop)⟩
    have shorter := (safe.2 none _ ⟨tail, by simp⟩ accepted).length_le
    simp at shorter
  · intro bad
    apply certified_cut (fun v => ⟨u, prior v⟩)
    apply public_rejection (prior none)
    rcases bad with h | h | h | h
    · exact Or.inl h
    · exact Or.inr (Or.inl h)
    · exact Or.inr (Or.inr (Or.inl h))
    · right; right; right
      rintro (_ | v) ok
      · exact h ok
      · exact h ok.1

-- A completed negative result of a required extracted check is a constructive
-- certificate for every suffix. No evaluation result is inferred from a timeout.
theorem rejected_gate {g : Gate}
    (prior : ∀ v, Run (admission rules localCheck v) pin s good u)
    (bound : rules.required (pin ++ good) u.epoch e g) (rejected : g.run = ok false)
    (tail : Log) : Safe (admission rules localCheck) pin s (good ++ e :: tail) good := by
  apply (cut_iff_public_fault prior tail).mpr
  right; right; right
  intro common
  have passed := common.2 g bound
  have h : g.run ⦃ b => b = true ⦄ := by rw [passed, WP.spec_ok]
  rw [rejected, WP.spec_ok] at h
  contradiction


-- With signer eligibility, transition shape and non-extracted checks established,
-- a safe cut needs an actual false result from at least one bound public gate.
theorem gate_certificate_iff {t : State}
    (prior : ∀ v, Run (admission rules localCheck v) pin s good u)
    (active : e.signer ∈ u.active) (fresh : e.signer ∉ u.retired)
    (applies : advance u e.op = some t) (other : rules.external (pin ++ good) u.epoch e)
    (tail : Log) :
    Safe (admission rules localCheck) pin s (good ++ e :: tail) good ↔
    ∃ g, rules.required (pin ++ good) u.epoch e g ∧ g.run = ok false := by
  constructor
  · intro safe
    by_contra missing
    have passed : rules.common (pin ++ good) u.epoch e := by
      refine ⟨other,?_⟩
      intro g bound
      obtain ⟨b,run⟩ := g.total
      cases b with
      | false => exact False.elim (missing ⟨g,bound,run⟩)
      | true => exact run
    rcases (cut_iff_public_fault prior tail).mp safe with inactive | retired | invalid | failed
    · exact inactive active
    · exact fresh retired
    · rw [applies] at invalid; contradiction
    · exact failed passed
  · rintro ⟨_,bound,failed⟩
    exact rejected_gate prior bound failed tail

-- Private checks can restrict processing but cannot authorize a publicly invalid link.
private theorem structural {receipt : Option R} {xs : Log} {t : State}
    (h : Run (admission rules localCheck receipt) pin s xs t) :
    Run (admission rules localCheck none) pin s xs t := by
  induction h with
  | stop => exact .stop
  | step sig live fresh change _ ih =>
    apply Run.step _ live fresh change ih
    cases receipt with
    | none => exact sig
    | some _ => exact sig.1

-- One plan must work for every world still compatible with the observation.
-- It is not enough that each world has its own (possibly different) safe plan.
theorem robust_recovery_iff {W : Type} (world : W) (possible : W → Rules)
    (extra : W → R → Evidence) (pin raw : Log) (s : State) :
    (∃ next, ∀ w, Safe (admission (possible w) (extra w)) pin s raw next) ↔
    ∀ xs, xs <+: raw →
      (∃ w, Valid (admission (possible w) (extra w)) pin s none xs) →
      ∀ w v, Valid (admission (possible w) (extra w)) pin s v xs := by
  let views := fun v : W × Option R => admission (possible v.1) (extra v.1) v.2
  have shared : (∃ next, ∀ w, Safe (admission (possible w) (extra w)) pin s raw next) ↔
      ∃ next, Safe views pin s raw next := by
    constructor
    · rintro ⟨next,h⟩
      exact ⟨next,fun v => (h v.1).1 v.2,fun v => (h v.1).2 v.2⟩
    · rintro ⟨next,h⟩
      exact ⟨next,fun w => ⟨fun v => h.1 (w,v),fun v => h.2 (w,v)⟩⟩
  rw [shared,safe_recovery_iff (world,none)]
  constructor
  · rintro agree xs sub ⟨w,pinned⟩ q v
    exact agree xs sub (w,none) (q,v) pinned
  · rintro uniform xs sub ⟨w,v⟩ ⟨q,d⟩ ⟨t,h⟩
    exact uniform xs sub ⟨w,t,structural (receipt := v) h⟩ q d

-- No device can safely cut on partial evidence if even one compatible completion
-- permits a pin. Conversely a common cut works if it is justified in every world.
theorem incomplete_evidence {W : Type} (possible : W → Rules) (extra : W → R → Evidence)
    (prior : ∀ w v, Run (admission (possible w) (extra w) v) pin s good u) (tail : Log) :
    (∀ w, Safe (admission (possible w) (extra w)) pin s (good ++ e :: tail) good) ↔
      ∀ w, PublicFault (possible w) (pin ++ good) u e :=
  forall_congr' fun w => cut_iff_public_fault (prior w) tail

-- If usability is made a condition of *log admission*, a single permanent private
-- rejection after a structural pin rules out every common repair, not just rollback.
theorem pinned_private_failure (device : R)
    (prior : Run (admission rules localCheck (some device)) pin s good u)
    (pinned : Valid (admission rules localCheck) pin s none (good ++ [e]))
    (fails : ¬ localCheck device (pin ++ good) u.epoch e) (tail : Log) :
    ¬ ∃ next, Safe (admission rules localCheck) pin s (good ++ e :: tail) next := by
  intro repaired
  have agree := (safe_recovery_iff none).mp repaired
  obtain ⟨_,h⟩ := agree _ ⟨tail,by simp⟩ none (some device) pinned
  cases resume_from_pin prior h with
  | step admitted _ _ _ _ => exact fails admitted.2

-- A valid eviction is positive evidence: the key remains retired in every
-- acceptable continuation, even when the removed device cannot read a successor.
theorem eviction_is_not_rejection {next tail : Log} {k : Key} {epoch : Oid} {members : List Key}
    (prior : Run (admission rules localCheck none) pin s good u)
    (pinned : Valid (admission rules localCheck) pin s none (good ++ [e]))
    (removal : e.op = .membership epoch members) (live : k ∈ u.active) (gone : k ∉ members)
    (repair : Safe (admission rules localCheck) pin s (good ++ e :: tail) next) :
    ∃ rest, next = good ++ e :: rest ∧ ∀ v, ∃ final,
      Run (admission rules localCheck v) pin s next final ∧ k ∈ final.retired ∧
      ∀ item ∈ rest, item.signer ≠ k := by
  obtain ⟨rest,eq⟩ := repair.2 none _ ⟨tail,by simp⟩ pinned
  have shape : next = good ++ e :: rest := by simpa using eq.symm
  refine ⟨rest,shape,?_⟩
  intro v
  obtain ⟨final,run⟩ := repair.1 v
  refine ⟨final,run,?_⟩
  rw [shape] at run
  obtain ⟨_,before,_,deny⟩ := revocation run removal
  cases deterministic prior before
  exact deny k live gone


-- Concrete example: at first import a single newly introduced block older than
-- the publication epoch suffices. This does not apply to inherited blocks.
theorem stale_import {required sealEpoch msg : Std.U64} {hasMsg : Bool} {blocks : Slice Std.U64}
    (prior : ∀ v, Run (admission rules localCheck v) pin s good u)
    (bound : rules.required (pin ++ good) u.epoch e (.freshness required sealEpoch hasMsg msg blocks))
    (i : Nat) (hi : i < blocks.length)
    (stale : (blocks.val[i]'(by simpa [Slice.length] using hi)).val < required.val)
    (tail : Log) : Safe (admission rules localCheck) pin s (good ++ e :: tail) good := by
  apply rejected_gate prior bound _ tail
  obtain ⟨v,run,spec⟩ := WP.spec_imp_exists
    (verify_outgoing_epochs_decision_soundness required sealEpoch hasMsg msg blocks)
  cases v with
  | Err _ => simp only [Gate.run,verdict,run,bind_ok]
  | Ok x =>
    cases x
    exact False.elim (Nat.not_le.mpr stale ((spec.mp rfl).2.2 i hi))

-- A real failure with the uniquely committed key rules out successful opening
-- with any other matching key. It still cannot erase an existing structural pin.
-- `opens` fixes all bytes, the path and context. Transient failures are not ¬opens.
theorem bound_private_failure {K : Type} (device : R)
    (prior : Run (admission rules localCheck (some device)) pin s good u)
    (pinned : Valid (admission rules localCheck) pin s none (good ++ [e]))
    (commit : K → Digest) (expected : Digest) (opens : K → Prop) (key : K)
    (matchesKey : commit key = expected)
    (binding : ∀ k, commit k = commit key → k = key)
    (failed : ¬ opens key)
    (requires : localCheck device (pin ++ good) u.epoch e → ∃ k, commit k = expected ∧ opens k)
    (tail : Log) :
    (∀ k, commit k = expected → ¬ opens k) ∧
    ¬ ∃ next, Safe (admission rules localCheck) pin s (good ++ e :: tail) next := by
  have impossible : ∀ k, commit k = expected → ¬ opens k := by
    intro k matchDigest
    rw [binding k (matchDigest.trans matchesKey.symm)]
    exact failed
  refine ⟨impossible,pinned_private_failure device prior pinned ?_ tail⟩
  intro passes
  obtain ⟨k,matched,opened⟩ := requires passes
  exact impossible k matched opened

end Publication.Continuity
