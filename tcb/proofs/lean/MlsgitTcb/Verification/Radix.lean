module
public import MlsgitTcb.Verification.Transport
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb

namespace Radix

-- Bit zero is the MSB. The extracted guard rejects regressions and out-of-key accesses.
theorem slot (floor bit : Std.Usize) :
    protocol.radix_slot floor bit ⦃ r => match r with
      | .None => bit.val < floor.val ∨ 256 ≤ bit.val
      | .Some (byte,shift,next) => floor.val ≤ bit.val ∧ bit.val < 256 ∧
          byte.val = bit.val / 8 ∧ byte.val < 32 ∧ shift.val + bit.val % 8 = 7 ∧
          next.val = bit.val + 1 ⦄ := by
  unfold protocol.radix_slot
  split
  · simp only [WP.spec_ok]; left; scalar_tac
  split
  · simp only [WP.spec_ok]; right; scalar_tac
  step as ⟨i,hi⟩
  step as ⟨r,hr⟩
  step as ⟨s,hs⟩
  step as ⟨k,hk⟩
  all_goals scalar_tac

-- A successful lazy membership or non-membership proof. Missing pages are errors, not absence.
variable {D K : Type} [DecidableEq K]
inductive Page (D K : Type) where
  | leaf (key : K)
  | fork (bit : Std.Usize) (left right : D)

variable (digest : Page D K → D) (side : K → Nat → Bool) (used : Page D K → Prop)
inductive Read (key : K) : D → Std.Usize → Bool → Nat → Prop where
  | leaf {stored floor} : used (.leaf stored) → Read key (digest (.leaf stored)) floor (decide (key = stored)) 0
  | fork {floor bit byte shift next : Std.Usize} {l r result count} :
      used (.fork bit l r) → protocol.radix_slot floor bit = ok (.Some (byte,shift,next)) →
      Read key (if side key bit.val then r else l) next result count →
      Read key (digest (.fork bit l r)) floor result (count+1)

variable {digest side used}

theorem bounded {key root floor result count}
    (run : Read digest side used key root floor result count) (start : floor.val ≤ 256) :
    floor.val + count ≤ 256 := by
  induction run with
  | leaf => omega
  | @fork floor bit byte shift next _ _ _ _ _ call _ ih =>
    have spec := slot floor bit
    rw [call,WP.spec_ok] at spec
    have := ih (by omega)
    omega

-- Compare a successful disk proof with a trusted construction trace under the same sealed root.
theorem same_answer (binding : ∀ x y, used x → used y → digest x = digest y → x = y) {key root floor floor₂ a b n m}
    (good : Read digest side used key root floor a n) (shown : Read digest side used key root floor₂ b m) :
    a = b := by
  induction good generalizing floor₂ b m with
  | @leaf stored floor live =>
    generalize eq : digest (.leaf stored) = id at shown
    cases shown with
    | leaf live' => cases binding _ _ live live' eq; rfl
    | fork live' _ _ => cases binding _ _ live live' eq
  | @fork floor bit _ _ _ l r _ _ live call _ ih =>
    generalize eq : digest (.fork bit l r) = id at shown
    cases shown with
    | leaf live' => cases binding _ _ live live' eq
    | fork live' other tail =>
      cases binding _ _ live live' eq
      exact ih tail

end Radix

namespace Publication

-- The stored prefix is authenticated to the device and bound to the pin. Only successful
-- lookups are eligible: a corrupt page cannot be interpreted as "not previously published".
theorem indexed_iff_full {G E D : Type} {signed : List Entry → Oid → Entry → Prop}
    {p a b : List Entry} {s u t : State}
    (parents : Oid → List Oid) (permit : List Entry → Entry → Oid → Prop)
    (api : List Entry → Entry → protocol.ImportGraph G Oid E) (seen : G → Oid → Bool)
    (contract : ∀ q e, ImportWalk.Adapter (api q e) seen parents (permit q e))
    (finite : ∀ x, ImportWalk.Fits parents x) (g : G)
    (pre : Run signed p s a u) (checked : Full parents permit p a)
    (root : D) (digest : Radix.Page D Oid → D) (side : Oid → Nat → Bool)
    (used : Radix.Page D Oid → Prop)
    (binding : ∀ x y, used x → used y → digest x = digest y → x = y)
    (built : ∀ x, ∃ v n, Radix.Read digest side used x root 0#usize v n ∧
      (v = true ↔ Covered parents (p ++ a) x))
    (opened : ∀ x, ∃ m, Radix.Read digest side used x root 0#usize (seen g x) m) :
    incremental api (p ++ a) g b ⦃ out =>
      (Run signed (p ++ a) u b t ∧ out ≠ none) ↔
      (Run signed p s (a ++ b) t ∧ Full parents permit p (a ++ b)) ⦄ := by
  apply reuse_iff_full parents permit api seen contract finite g pre checked
  intro x
  obtain ⟨v,n,good,exactSet⟩ := built x
  obtain ⟨m,read⟩ := opened x
  rw [← Radix.same_answer binding good read]
  exact exactSet

end Publication
