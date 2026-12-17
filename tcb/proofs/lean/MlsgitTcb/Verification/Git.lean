module
public import MlsgitTcb.Verification.Checkout
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb Preservation Checkout

namespace Git

-- The nontrivial case delegates to the same text merger or binary conflict policy.
def threeWay (both : Bytes → Bytes → Bytes → Bytes) (base : Bytes) (present : Bool)
    (ours theirs : Bytes) :=
  if ours = theirs ∨ (present = true ∧ theirs = base) then ours
  else if present = true ∧ ours = base then theirs else both base ours theirs

def select (both : Bytes → Bytes → Bytes → Bytes) (base ours theirs : Bytes) :
    protocol.MergeChoice → Bytes
  | .Ours => ours
  | .Theirs => theirs
  | .Both => both base ours theirs

theorem merge (base ours theirs : Buffer) (present : Bool) (both : Bytes → Bytes → Bytes → Bytes) :
    protocol.merge_choice base present ours theirs ⦃ result =>
      select both base.val ours.val theirs.val result = threeWay both base.val present ours.val theirs.val ⦄ := by
  unfold protocol.merge_choice
  apply WP.spec_bind (same ours theirs)
  intro eq he
  cases eq with
  | true => simp [select,threeWay,he.mp rfl]
  | false =>
    cases present with
    | false => simp_all [select,threeWay]
    | true =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      apply WP.spec_bind (same theirs base)
      intro t ht
      cases t with
      | true => simp [select,threeWay,ht.mp rfl]
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        apply WP.spec_bind (same ours base)
        intro o ho
        cases o <;> simp_all [select,threeWay]

-- Slots include HEAD, stash trees and index stages. Paths and modes are observable.
abbrev Key := String × Nat
abbrev Tree (α : Type) := Key → Option (Nat × α)
variable {W : Type} (pack : String → Std.U64 → Payload → W)
  (unpack : String → Bytes → Std.U64 → W → Option Payload)
  (limit : Nat) (secret : Std.U64 → Bytes) (lookup : Std.U64 → RustM (Option Bytes))
  (both : Bytes → Bytes → Bytes → Bytes)

def Related (t : Tree (Chain W)) (p : Tree Bytes) := ∀ k,
  match t k, p k with
  | none, none => True
  | some (m,c), some (n,b) => m = n ∧ Represents (pack k.1) limit secret lookup c b
  | _, _ => False

inductive Action where
  | write (mode : Nat) (data : Bytes)
  | erase
  | copy (slot : Nat)
  | merge (mode : Nat) (base ours theirs : Nat) (present : Bool)

abbrev Change := Key × Action

def value (p : Tree Bytes) (path : String) (i : Nat) : Bytes :=
  ((p (path,i)).map Prod.snd).getD []

def applyPlain (p : Tree Bytes) (c : Change) :=
  let path := c.1.1
  Function.update p c.1 (match c.2 with
    | .write m data => some (m,data)
    | .erase => none
    | .copy i => p (path,i)
    | .merge m b o t present => some (m,threeWay both (value p path b) present
        (value p path o) (value p path t)))

inductive Load (t : Tree (Chain W)) (path : String) (i : Nat) : Buffer → Prop where
  | missing {b : Buffer} : t (path,i) = none → b.val = [] → Load t path i b
  | found {b m c} : t (path,i) = some (m,c) → read (unpack path) lookup c = ok (some b) → Load t path i b

-- Writes include path rebinding, full rewrites and checked deltas. Copies preserve the path.
inductive Prepare (s : Tree (Chain W)) (k : Key) : Action → Option (Nat × Chain W) → Prop where
  | write {m b c} : Represents (pack k.1) limit secret lookup c b → Prepare s k (.write m b) (some (m,c))
  | reuse {m b c raw disk} : s k = some (m,c) → read (unpack k.1) lookup c = ok (some b) →
      protocol.worktree_action false disk raw b = ok .Reuse → Prepare s k (.write m disk.val) (some (m,c))
  | erase : Prepare s k .erase none
  | copy {i} : Prepare s k (.copy i) (s (k.1,i))
  | merge {m b o t present x y z choice c} : Load unpack lookup s k.1 b x →
      Load unpack lookup s k.1 o y → Load unpack lookup s k.1 t z →
      protocol.merge_choice x present y z = ok choice →
      Represents (pack k.1) limit secret lookup c (select both x.val y.val z.val choice) →
      Prepare s k (.merge m b o t present) (some (m,c))

variable {pack unpack limit secret lookup both}
  (codec : ∀ path e payload, unpack path (secret e) e (pack path e payload) = some payload)
include codec

private theorem loaded {s p path i b} (agree : Related pack limit secret lookup s p)
    (h : Load unpack lookup s path i b) : b.val = value p path i := by
  have rel := agree (path,i)
  unfold value
  cases h with
  | missing absent empty => rw [absent] at rel; cases hp : p (path,i) <;> simp_all
  | found actual decoded =>
    rw [actual] at rel
    cases hp : p (path,i) with
    | none => simp [hp] at rel
    | some v =>
      simp only [hp] at rel
      obtain ⟨_,cover,data,written,eq⟩ := rel
      have h := (preservation (pack path) (unpack path) secret (codec path) lookup cover written).2.2
      rw [decoded, WP.spec_ok] at h
      obtain ⟨_,h,bytes⟩ := h
      cases h; exact bytes.trans eq

theorem simulation {s p k a out} (agree : Related pack limit secret lookup s p)
    (step : Prepare pack unpack limit secret lookup both s k a out) :
    Related pack limit secret lookup (Function.update s k out) (applyPlain both p (k,a)) := by
  intro j
  by_cases eq : j = k
  · subst j
    simp only [applyPlain,Function.update_self]
    cases step with
    | write h => exact ⟨rfl,h⟩
    | erase => trivial
    | copy => exact agree _
    | @reuse m b c raw disk actual decoded action =>
      have rel := agree k
      rw [actual] at rel
      have readEq := loaded codec agree (Load.found (path := k.1) (i := k.2) actual decoded)
      have h := checkout false disk raw b
      rw [action,WP.spec_ok] at h
      rw [h,readEq]; unfold value
      cases hp : p k <;> simp_all
    | @merge m b o t present x y z choice c hb ho ht hc rep =>
      have h := merge x y z present both
      rw [hc, WP.spec_ok] at h
      rw [h,loaded codec agree hb,loaded codec agree ho,loaded codec agree ht] at rep
      exact ⟨rfl,rep⟩
  · simpa [applyPlain,eq] using agree j

omit codec in
inductive Batch (pack : String → Std.U64 → Payload → W)
    (unpack : String → Bytes → Std.U64 → W → Option Payload) (limit : Nat)
    (secret : Std.U64 → Bytes) (lookup : Std.U64 → RustM (Option Bytes))
    (both : Bytes → Bytes → Bytes → Bytes) : Tree (Chain W) → List Change → Tree (Chain W) → Prop where
  | stop {s} : Batch pack unpack limit secret lookup both s [] s
  | more {s k a out rest t} : Prepare pack unpack limit secret lookup both s k a out →
      Batch pack unpack limit secret lookup both (Function.update s k out) rest t →
      Batch pack unpack limit secret lookup both s ((k,a)::rest) t

-- Git publishes the lockfile once, not one path at a time. Aborted preparations may be any prefix.
theorem index_transaction {s p changes t} (agree : Related pack limit secret lookup s p)
    (steps : Batch pack unpack limit secret lookup both s changes t) (published : Bool) :
    Related pack limit secret lookup (if published then t else s)
      (if published then changes.foldl (applyPlain both) p else p) ∧
    ∀ k, (published = false ∨ k ∉ changes.map Prod.fst) → (if published then t else s) k = s k := by
  cases published with
  | false => simp [agree]
  | true =>
    simp only [↓reduceIte, Bool.true_eq_false, false_or]
    induction steps generalizing p with
    | stop => exact ⟨agree,by simp⟩
    | @more s k a out rest t step _ ih =>
      obtain ⟨rel,frame⟩ := ih (simulation codec agree step)
      refine ⟨rel,?_⟩
      intro j hj
      simp only [List.map_cons,List.mem_cons,not_or] at hj
      rw [frame j hj.2,Function.update_of_ne hj.1]

end Git
