module
public import MlsgitTcb.Verification.Disaster
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb Preservation

namespace Credential

-- Design contract for one enrollment on one authenticated chain. No local state.
-- seed i: the credential and Git restore a receiver at i. receive i: the transition
-- into i can be processed from i-1. A content key is NOT a receiver state.
structure Trace where
  seed : Nat → Prop
  receive : Nat → Prop
  rung : Nat → Prop

variable {t : Trace} {last : Nat}

inductive Receiver (t : Trace) : Nat → Prop where
  | start {i} : t.seed i → Receiver t i
  | step {i} : Receiver t i → t.receive (i+1) → Receiver t (i+1)

inductive KeyAt (t : Trace) : Nat → Prop where
  | exportKey {i} : Receiver t i → KeyAt t i
  | previous {i} : KeyAt t (i+1) → t.rung (i+1) → KeyAt t i

-- A cut can be an own Commit, an unreadable delivery, or a membership boundary.
def Route (t : Trace) (last : Nat) :=
  ∃ j, t.seed j ∧ j ≤ last ∧ ∀ i, j < i → i ≤ last → t.receive i

def Cutoff (t : Trace) (last : Nat) :=
  (∀ i, t.seed i → i ≤ last) ∧ ¬ t.receive (last+1)

private theorem route_iff : Receiver t last ↔ Route t last := by
  constructor
  · intro h
    induction h with
    | @start i seed => exact ⟨i,seed,le_rfl,by intros; omega⟩
    | @step i _ step ih =>
      obtain ⟨j,seed,le,run⟩ := ih
      refine ⟨j,seed,by omega,?_⟩
      intro k lt high
      by_cases eq : k = i+1
      · exact eq.symm ▸ step
      exact run k lt (by omega)
  · rintro ⟨j,seed,le,run⟩
    induction last with
    | zero =>
      have eq : j = 0 := by omega
      exact eq ▸ Receiver.start seed
    | succ i ih =>
      by_cases eq : j = i+1
      · exact eq ▸ Receiver.start seed
      exact .step (ih (by omega) (fun k lt hi => run k lt (by omega))) (run _ (by omega) le_rfl)

private theorem bound (cut : Cutoff t last) {i} (key : KeyAt t i) : i ≤ last := by
  induction key with
  | @exportKey k state =>
    obtain ⟨j,seed,_,run⟩ := route_iff.mp state
    have := cut.1 j seed
    by_contra tooLate
    exact cut.2 (run _ (by omega) (by omega))
  | previous _ _ ih => omega

private theorem descend (top : Receiver t last) (ladder : ∀ i, i < last → t.rung (i+1))
    {i} (le : i ≤ last) : KeyAt t i := by
  suffices ∀ n, ∀ k, k+n = last → KeyAt t k from this (last-i) i (by omega)
  intro n
  induction n with
  | zero => intro k eq; simp at eq; exact eq.symm ▸ KeyAt.exportKey top
  | succ n ih => intro k eq; exact .previous (ih (k+1) (by omega)) (ladder k (by omega))

-- Necessary AND sufficient. No amount of ladder material repairs a lost forward path.
theorem frontier (cut : Cutoff t last) (ladder : ∀ i, i < last → t.rung (i+1)) :
    (∀ i, KeyAt t i ↔ i ≤ last) ↔ Route t last := by
  constructor
  · intro complete
    have atTip := (complete last).mpr le_rfl
    generalize eq : last = k at atTip
    cases atTip with
    | exportKey state => exact route_iff.mp (eq.symm ▸ state)
    | previous later _ => have := bound cut later; omega
  · intro path i
    exact ⟨bound cut, descend (route_iff.mpr path) ladder⟩

-- Admission needs the earlier ladder. After that, each transition supplies either
-- a fresh receiver or a replay step; even losing ALL later rungs is harmless.
structure Enrollment (t : Trace) (join last : Nat) : Prop where
  admitted : t.seed join
  valid : join ≤ last
  history : ∀ i, i < join → t.rung (i+1)
  advance : ∀ i, join ≤ i → i < last → t.seed (i+1) ∨ t.receive (i+1)
  cutoff : Cutoff t last

theorem coverage {join} (h : Enrollment t join last) (i : Nat) : KeyAt t i ↔ i ≤ last := by
  refine ⟨bound h.cutoff, ?_⟩
  intro le
  by_cases past : i ≤ join
  · exact descend (.start h.admitted) h.history past
  suffices ∀ k, join ≤ k → k ≤ last → Receiver t k from .exportKey (this i (by omega) le)
  intro k
  induction k with
  | zero =>
    intro lo _
    have eq : join = 0 := by omega
    exact eq ▸ Receiver.start h.admitted
  | succ k ih =>
    intro lo hi
    by_cases eq : join = k+1
    · exact eq ▸ Receiver.start h.admitted
    rcases h.advance k (by omega) hi with seed | step
    · exact .start seed
    exact .step (ih (by omega) (by omega)) step

open Publication

-- One recovered lookup for every selected file across historical tips and merge parents.
theorem recover {I W : Type} (revision : I → Oid) (chain : I → Disaster.Chain W) (data : I → Buffer)
    (parents : Oid → List Oid) (log : List Entry) (signed : List Entry → Oid → Entry → Prop)
    (s : State) (empty : ∀ b, s.heads b = none)
    (published : ∀ i, ∃ (a b : List Entry) (u : State) (branch : Ref) (tip : Oid),
      log = a ++ b ∧ Run signed [] s a u ∧ u.heads branch = some tip ∧
      ImportWalk.Reach parents tip (revision i))
    {join : Nat} (enrollment : Enrollment t join last)
    (secret : Std.U64 → Bytes) (lookup : Std.U64 → RustM (Option Bytes))
    (reader : ∀ e : Std.U64, KeyAt t e.val → lookup e ⦃ k => k = some (secret e) ⦄)
    (pack : Std.U64 → Payload → W) (unpack : Bytes → Std.U64 → W → Option Payload)
    (codec : ∀ e payload, unpack (secret e) e (pack e payload) = some payload)
    {limit : Nat} (written : ∀ i, Written pack limit (chain i) (data i)) :
    (∀ e, KeyAt t e ↔ e ≤ last) ∧ ∀ i, Covered parents log (revision i) ∧
      ((∀ e w, (e,w) ∈ chain i → e.val ≤ last) →
       read unpack lookup (chain i) ⦃ r => ∃ out, r = some out ∧ out.val = (data i).val ⦄) := by
  have keys := coverage enrollment
  refine ⟨keys, ?_⟩
  intro i
  obtain ⟨a,b,u,branch,tip,rfl,run,head,reach⟩ := published i
  refine ⟨⟨tip,(retains_historical_tip run head).resolve_left (by simp [empty]),reach⟩,?_⟩
  intro past
  exact (preservation pack unpack secret codec lookup
    (fun e w mem => reader e ((keys _).mpr (past e w mem))) (written i)).2.2

end Credential
