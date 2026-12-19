module
public import MlsgitTcb.Verification.Wire
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb MlsgitTcb.Verification Wire

-- Design analysis, not format 5: first publication currently requires the live epoch.
namespace Floor

-- The signed kind of the transition into each epoch, public in `epoch_meta.json`.
-- Format 5 batches are homogeneous: a welcome only adds; removal and rotation exclude.
inductive Change where | add | remove | rotate

def excludes : Change → Bool
  | .add => false
  | _ => true

variable (kind : Nat → Change)

-- Last excluding transition at or before `E`; genesis counts as zero.
def floor : Nat → Nat
  | 0 => 0
  | n+1 => if excludes (kind (n+1)) then n+1 else floor n

private theorem bounded : ∀ E, floor kind E ≤ E
  | 0 => le_rfl
  | n+1 => by
    unfold floor
    split
    · exact le_rfl
    · exact (bounded n).trans (Nat.le_succ n)

private theorem real : ∀ E, 0 < floor kind E → excludes (kind (floor kind E)) = true
  | 0 => by simp [floor]
  | n+1 => by
    unfold floor
    split
    · intro _; assumption
    · exact real n

private theorem last : ∀ E c, 0 < c → c ≤ E → excludes (kind c) = true → c ≤ floor kind E
  | 0, c, pos, le, _ => by omega
  | n+1, c, pos, le, ex => by
    unfold floor
    split
    · exact le
    · next skip =>
      have : c ≠ n+1 := fun eq => skip (eq ▸ ex)
      exact last n c pos (by omega) ex

-- An excluded principal holds exactly the epoch keys below its cut (`Wire.knows_iff`).
-- Exact rule: content at epoch `e` evades every exclusion up to `E` iff `floor E ≤ e`.
theorem threshold_iff (E e : Nat) :
    (∀ c, 0 < c → c ≤ E → excludes (kind c) = true → ¬ Knows c e) ↔ floor kind E ≤ e := by
  constructor
  · intro safe
    by_contra low
    have pos : 0 < floor kind E := by omega
    exact safe _ pos (bounded kind E) (real kind E pos) (knows_iff.mpr (by omega))
  · intro above c pos le ex k
    have := last kind E c pos le ex
    have := knows_iff.mp k
    omega

-- Members, and later joiners through the backward ladder, hold every key up to `E`.
inductive Principal where
  | member
  | excluded (cut : Nat)

def Holds : Principal → Nat → Prop
  | .member, _ => True
  | .excluded c, e => Knows c e

-- An exclusion that already happened was a signed removal or rotation.
def Real (E : Nat) : Principal → Prop
  | .member => True
  | .excluded c => c ≤ E → 0 < c ∧ excludes (kind c) = true

-- Re-encrypting from an epoch between the floor and `E` changes nobody's access.
theorem addition_neutral (E e : Nat) (above : floor kind E ≤ e) (le : e ≤ E)
    (p : Principal) (real : Real kind E p) : Holds p e ↔ Holds p E := by
  cases p with
  | member => simp [Holds]
  | excluded c =>
    simp only [Holds, knows_iff]
    by_cases past : c ≤ E
    · obtain ⟨pos,ex⟩ := real past
      have := last kind E c pos past ex
      constructor <;> intro <;> omega
    · constructor <;> intro <;> omega

-- The extracted decisions already accept a floor as `required` with the live epoch as
-- `live`. Acceptance needs a member whose live key signed, so no rotation since sealing,
-- and bounds the seal, message and every newly introduced block by the floor.
theorem relaxed (lowest live sealed msg : Std.U64) (member liveSig histSig : Bool)
    (blocks : Slice Std.U64) (auth : protocol.CommitAuth)
    (signed : protocol.verify_commit_decision sealed live member liveSig histSig false = ok (.Ok auth))
    (fresh : protocol.verify_outgoing_epochs_decision lowest sealed true msg blocks = ok (.Ok ())) :
    lowest.val ≤ sealed.val ∧ sealed.val ≤ live.val ∧ member = true ∧ liveSig = true ∧
      lowest.val ≤ msg.val ∧ ∀ k (hk : k < blocks.length),
        lowest.val ≤ (blocks.val[k]'(by simpa [Slice.length] using hk)).val := by
  have sig := verify_commit_decision_post_removal_and_pcs_unforgeability sealed live member liveSig histSig false
  rw [signed, WP.spec_ok] at sig
  obtain ⟨le,mem,path⟩ := sig.1 auth rfl
  have out := verify_outgoing_epochs_decision_soundness lowest sealed true msg blocks
  rw [fresh, WP.spec_ok] at out
  obtain ⟨a,b,c⟩ := out.mp rfl
  refine ⟨a,le,mem,?_,b rfl,c⟩
  rcases path with ⟨_,live⟩ | ⟨_,_,_,never⟩
  · exact live
  · cases never

-- With `required` = floor, every epoch the publication introduces evades all removals and
-- rotations so far. Under the separate tree ceiling (`x ≤ live`), each such epoch is held by
-- exactly the principals who hold the live key: re-encryption after a welcome buys nothing.
theorem additions_need_no_reencryption (lowest live sealed msg : Std.U64)
    (member liveSig histSig : Bool) (blocks : Slice Std.U64) (auth : protocol.CommitAuth)
    (computed : lowest.val = floor kind live.val)
    (signed : protocol.verify_commit_decision sealed live member liveSig histSig false = ok (.Ok auth))
    (fresh : protocol.verify_outgoing_epochs_decision lowest sealed true msg blocks = ok (.Ok ()))
    (x : Nat) (introduced : x = sealed.val ∨ x = msg.val ∨ ∃ (k : Nat) (hk : k < blocks.length),
      x = (blocks.val[k]'(by simpa [Slice.length] using hk)).val) :
    (∀ c, 0 < c → c ≤ live.val → excludes (kind c) = true → ¬ Knows c x) ∧
      (x ≤ live.val → ∀ p, Real kind live.val p → (Holds p x ↔ Holds p live.val)) := by
  obtain ⟨s,_,_,_,m,b⟩ := relaxed lowest live sealed msg member liveSig histSig blocks auth signed fresh
  have above : floor kind live.val ≤ x := by
    rw [← computed]
    rcases introduced with rfl | rfl | ⟨k,hk,rfl⟩
    · exact s
    · exact m
    · exact b k hk
  exact ⟨(threshold_iff kind _ x).mpr above,
    fun ceiling p real => addition_neutral kind _ x above ceiling p real⟩


-- Pure additions never delete or rotate existing signing keys, so seals and messages
-- signed at or above the floor still validate under the author's live key at `E`.
theorem signer_persists (roster : Nat → Nat → Option Nat)
    (addOnly : ∀ n, kind (n+1) = .add → ∀ m k, roster n m = some k → roster (n+1) m = some k)
    (E e m k : Nat) (above : floor kind E ≤ e) (le : e ≤ E) (active : roster e m = some k) :
    roster E m = some k := by
  induction E with
  | zero =>
    have eq : e = 0 := by omega
    exact eq ▸ active
  | succ n ih =>
    by_cases top : e = n+1
    · exact top ▸ active
    have exFalse : excludes (kind (n+1)) = false := by
      cases h : excludes (kind (n+1)) with
      | false => rfl
      | true =>
        simp [floor, h] at above
        omega
    have isAdd : kind (n+1) = .add := by
      cases hk : kind (n+1) with
      | add => rfl
      | remove => simp [hk, excludes] at exFalse
      | rotate => simp [hk, excludes] at exFalse
    have below : floor kind n ≤ e := by
      simpa [floor, exFalse] using above
    exact addOnly n isAdd m k (ih below (by omega))

end Floor
