module
public import MlsgitTcb.Verification.Import
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb

namespace Publication

variable {signed : List Entry → Oid → Entry → Prop} {p a b : List Entry} {s u t : State}

private theorem join_run (pre : Run signed p s a u) (post : Run signed (p ++ a) u b t) :
    Run signed p s (a ++ b) t := by
  induction pre with
  | stop => simpa using post
  | step sig live fresh accept _ ih =>
    exact .step sig live fresh accept (ih (by simpa using post))

private theorem full_append (parents : Oid → List Oid) (permit : List Entry → Entry → Oid → Prop) :
    Full parents permit p (a ++ b) ↔ Full parents permit p a ∧ Full parents permit (p ++ a) b := by
  induction a generalizing p with
  | nil => simp [show Full parents permit p [] by simp [Full]]
  | cons e rest ih =>
    rw [List.cons_append, full_cons, full_cons, ih]
    simp [and_assoc]

-- Both directions: reuse of verified state accepts exactly the same suffix and final view.
theorem reuse_iff_full {G E : Type} (parents : Oid → List Oid)
    (permit : List Entry → Entry → Oid → Prop)
    (api : List Entry → Entry → protocol.ImportGraph G Oid E) (seen : G → Oid → Bool)
    (contract : ∀ q e, ImportWalk.Adapter (api q e) seen parents (permit q e))
    (finite : ∀ x, ImportWalk.Fits parents x) (g : G)
    (pre : Run signed p s a u) (checked : Full parents permit p a)
    (exactSeen : ∀ x, seen g x = true ↔ Covered parents (p ++ a) x) :
    incremental api (p ++ a) g b ⦃ out =>
      (Run signed (p ++ a) u b t ∧ out ≠ none) ↔
      (Run signed p s (a ++ b) t ∧ Full parents permit p (a ++ b)) ⦄ := by
  apply WP.spec_mono (incremental_iff_full parents permit api seen contract finite _ _ _ exactSeen)
  intro result h
  rw [full_append]
  cases result with
  | none => exact ⟨fun x => False.elim (x.2 rfl),fun x => False.elim (h x.2.2)⟩
  | some out =>
    exact ⟨fun x => ⟨join_run pre x.1,checked,h.1⟩,fun x => ⟨resume_from_pin pre x.1,by simp⟩⟩

end Publication

namespace Transport
abbrev Id := core.option.Option Nat
abbrev Edit := protocol.RefEdit String Nat
abbrev Plan := protocol.PushPlan String Nat
abbrev Refs := String → Id

def leases (p : Plan) (s : Refs) :=
  s p.log.name = p.log.old ∧ s p.destination.name = p.destination.old ∧
  ∀ g, p.genesis = .Some g → s g.name = g.old

def put (s : Refs) (e : Edit) := Function.update s e.name e.new

def applyEdits (p : Plan) (s : Refs) :=
  let r := put (put s p.log) p.destination
  match p.genesis with
  | .None => r
  | .Some g => put r g

-- Atomic server contract; refusal or a lost connection may leave the original refs unchanged.
def Server (p : Plan) (s t : Refs) := t = s ∨ leases p s ∧ t = applyEdits p s

theorem transaction (log epoch : String) (parent tip current : Nat) (edit : Edit)
    (distinct : log ≠ edit.name) (separate : log ≠ epoch)
    (membership boot : Bool) (kind : membership = true ↔ edit.name = epoch)
    (s t : Refs) (p : Plan)
    (built : protocol.push_plan log epoch parent tip current edit membership boot = ok (.Some p))
    (server : Server p s t) (changed : t ≠ s) :
    s log = (if boot then .None else .Some parent) ∧ s edit.name = edit.old ∧
    t log = .Some tip ∧ t edit.name = edit.new ∧
    (boot = true → membership = false ∧ edit.old = .None ∧ edit.new ≠ .None ∧
      s epoch = .None ∧ t epoch = .Some current) ∧
    ∀ r, r ≠ log → r ≠ edit.name → (boot = true → r ≠ epoch) → t r = s r := by
  obtain ⟨old,rfl⟩ := server.resolve_left changed
  cases boot with
  | false =>
    simp [protocol.push_plan] at built
    subst p
    simp [leases] at old
    simp [applyEdits,put,distinct,old]
    intro r a b; simp [a,b]
  | true =>
    rcases edit with ⟨dst,o,n⟩
    simp only at distinct kind
    cases membership <;> cases o <;> cases n <;> simp [protocol.push_plan,core.option.Option.is_some,core.option.Option.is_none] at built
    subst p
    have ne : dst ≠ epoch := by simp_all
    simp [leases] at old
    simp [applyEdits,put,distinct,ne,separate,old]
    intro r a b c; simp [a,b,c]

end Transport
