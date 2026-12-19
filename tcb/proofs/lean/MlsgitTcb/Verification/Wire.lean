module
public import MlsgitTcb.Verification.Adapter
public import MlsgitTcb.Verification.Composition
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb Publication Freshness
open Preservation (Bytes Buffer)

namespace Wire

-- A proposed extension, not an accepted server transaction. The receiver may
-- observe the whole pack before refusing the lease, and may see it repeatedly.
structure Attempt where
  parents : Adapter.Parents
  facts : List Entry → Entry → Oid → Evidence
  past : List Entry
  proposal : Entry
  checked : Imported parents (fun p e x => (facts p e x).guards) past proposal

abbrev Attempt.atCommit (a : Attempt) := a.facts a.past a.proposal

def New (a : Attempt) (x : Oid) :=
  Covered a.parents (a.past ++ [a.proposal]) x ∧ ¬ Covered a.parents a.past x

private theorem authorized {a : Attempt} {x} (fresh : New a x) : (a.atCommit x).authorized := by
  have full := imported_full _ _ a.checked
  exact (guards_iff_authorized _).mp (((full_cons _ _ _ _ []).mp full).1 x fresh.1 fresh.2)

-- Symbolic closure: expose all prior exporters, not merely the last one.
-- Existing and repair bundles both point strictly backwards. No re-admission.
inductive Knows (cut : Nat) : Nat → Prop where
  | prior {e} : e < cut → Knows cut e
  | unwrap {e j} : Knows cut e → j < e → Knows cut j

theorem knows_iff {cut e : Nat} : Knows cut e ↔ e < cut := by
  constructor
  · intro h
    induction h with
    | prior h => exact h
    | unwrap _ edge ih => exact edge.trans ih
  · exact Knows.prior

private theorem excluded {cut e} (fresh : cut ≤ e) : ¬ Knows cut e :=
  fun h => Nat.not_lt_of_ge fresh (knows_iff.mp h)

inductive Kind where | block | message
abbrev Item := Kind × Nat × Bytes

-- The Git adapter accounts for every varying payload. Existing objects, public
-- metadata and inherited same-path prefixes are fixed across the two worlds.
inductive Sent (cut : Nat) : Item → Item → Prop where
  | fixed (v : Item) : Sent cut v v
  | message {a : Attempt} {x} {l r : Bytes} (fresh : New a x) (adopted : cut ≤ (a.atCommit x).epoch.val)
      (size : l.length = r.length) :
      Sent cut (.message,(a.atCommit x).msg.val,l) (.message,(a.atCommit x).msg.val,r)
  | block {a : Attempt} {x sep source leaves rows} {i : Nat} {b : Buffer} {l r : Bytes} (fresh : New a x)
      (adopted : cut ≤ (a.atCommit x).epoch.val)
      (trace : Adapter.Collected sep a.parents source x (a.atCommit x) leaves rows)
      (row : Adapter.Row) (mem : row ∈ rows) (position : row.file.current[i]? = some b)
      (size : l.length = r.length)
      (same : ∀ y ∈ a.parents x, ∀ blocks, source y row.file.path.val = some blocks →
        (∀ j ≤ i, ∃ p q : Buffer, row.file.current[j]? = some p ∧ blocks[j]? = some q ∧ p.val = q.val) → l = r) :
      Sent cut (.block,(row.file.epoch b).val,l) (.block,(row.file.epoch b).val,r)

-- Every difference in the receiver's view uses an exporter outside that closure.
theorem protected_site {cut l r} (sent : Sent cut l r) :
    l = r ∨ (l.1 = r.1 ∧ l.2.1 = r.2.1 ∧ l.2.2.length = r.2.2.length ∧ ¬ Knows cut l.2.1) := by
  cases sent with
  | message fresh adopted size =>
    have eq := (authorized fresh).2.2.2.2.1.2.2
    exact .inr ⟨rfl,rfl,size,excluded (eq.symm ▸ adopted)⟩
  | block fresh adopted trace row mem pos size same =>
    have bound := Adapter.bind_row trace (authorized fresh) row mem _ _ pos
    rcases bound.2.2.2.2.2 with eq | ⟨y,edge,blocks,source,matched⟩
    · exact .inr ⟨rfl,rfl,size,excluded (eq.symm ▸ adopted)⟩
    · exact .inl (by rw [same y edge blocks source matched])
  | fixed => exact .inl rfl

-- Counts on a common finite tape space, as in Freshness.hybrid. The key-game
-- switch is paid per world, not per retry; the ideal codec loss is per site.
theorem confidentiality {cut : Nat} (real ideal : List Item → Nat) (keyCost siteCost : Nat)
    {left right : List Item} (sent : List.Forall₂ (Sent cut) left right)
    (keysL : Close (real left) (ideal left) keyCost)
    (keysR : Close (real right) (ideal right) keyCost)
    (single : ∀ before after (k : Kind) e (a b : Bytes), ¬ Knows cut e → a.length = b.length →
      Close (ideal (before ++ (k,e,a) :: after)) (ideal (before ++ (k,e,b) :: after)) siteCost) :
    Close (real left) (real right) (2 * keyCost + left.length * siteCost) := by
  have chain : ∀ xs ys, List.Forall₂ (Sent cut) xs ys → ∀ pre,
      Close (ideal (pre ++ xs)) (ideal (pre ++ ys)) (xs.length * siteCost) := by
    intro xs ys h
    induction h with
    | nil => simp [Close]
    | @cons x y xs ys first _ ih =>
      intro pre
      have one : Close (ideal (pre ++ x :: xs)) (ideal (pre ++ y :: xs)) siteCost := by
        rcases protected_site first with eq | ⟨kind,epoch,size,unknown⟩
        · simp [eq,Close]
        obtain ⟨k,e,a⟩ := x
        obtain ⟨j,f,b⟩ := y
        simp only at kind epoch
        subst j f
        exact single pre xs k e a b unknown size
      have rest := ih (pre ++ [y])
      simp only [Close,List.length_cons,Nat.succ_mul,List.append_assoc,List.singleton_append] at rest one ⊢
      omega
  have middle := chain left right sent []
  simp only [Close,List.nil_append] at middle keysL keysR ⊢
  omega

end Wire
