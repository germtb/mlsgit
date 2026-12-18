module
public import MlsgitTcb.Verification.Composition
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb Preservation

namespace Disaster

-- The only surviving inputs are a trusted Git selection and an authenticated MLSR1 body.
-- No MLS group, device, journal, ladder or online service is available to the reader.
variable {W : Type} {commit : Nat → Bytes → Bytes} {expected : Nat → Bytes} {body : Body}
  {pack : Std.U64 → Payload → W} {unpack : Bytes → Std.U64 → W → Option Payload}
  {secret : Std.U64 → Bytes} {limit : Nat}

abbrev Chain (W : Type) := List (Std.U64 × W)

def Supplies (body : Body) (chain : Chain W) :=
  ∀ e w, (e,w) ∈ chain → e.val * 32 + 32 ≤ body.length

private theorem missing (body : Buffer) (e : Std.U64) (outside : ¬ e.val * 32 + 32 ≤ body.length) :
    lookupSlot body e ⦃ r => r = none ⦄ := by
  unfold lookupSlot
  apply WP.spec_bind (offset _ _)
  intro slot spec
  cases slot with
  | none => simp
  | some pos =>
    obtain ⟨_,eq,room⟩ := spec
    rw [Slice.len_val, eq] at room
    exact False.elim (outside room)

variable (writes : Export commit expected body)
  (binding : ∀ e : Std.U64, ∀ k : Preservation.Key,
    commit e.val k.val = expected e.val → k.val = secret e)
  (codec : ∀ e payload, unpack (secret e) e (pack e payload) = some payload)
include writes binding codec

private theorem incomplete {chain : Chain W} {data : Buffer} (written : Written pack limit chain data)
    (gap : ¬ Supplies body chain) : read unpack (lookupSlot body) chain ⦃ r => r = none ⦄ := by
  induction written with
  | full e data cap =>
    erw [Preservation.read]
    apply WP.spec_bind (missing body e (by simpa [Supplies] using gap))
    rintro _ rfl; simp
  | @delta tail old e ops data prior room fits checked ih =>
    erw [Preservation.read]
    by_cases present : e.val * 32 + 32 ≤ body.length
    · have rest : ¬ Supplies body tail := by
        intro cover
        apply gap
        intro i w mem
        rcases List.mem_cons.mp mem with eq | other
        · cases eq; exact present
        · exact cover i w other
      apply WP.spec_bind (exported_slot writes e present _ (binding e))
      rintro _ rfl
      simp only [Option.bind_some, codec]
      apply WP.spec_bind (ih rest)
      rintro _ rfl; simp
    · apply WP.spec_bind (missing body e present)
      rintro _ rfl; simp

-- Exact success AND fail-closed rejection for any selected well-written file version.
theorem exact_read {chain : Chain W} {data : Buffer} (written : Written pack limit chain data) :
    read unpack (lookupSlot body) chain ⦃ r =>
      (r = none ↔ ¬ Supplies body chain) ∧ ∀ out, r = some out → out.val = data.val ⦄ := by
  by_cases covered : Supplies body chain
  · have good := (preservation pack unpack secret codec (lookupSlot body)
      (fun e w mem => exported_slot writes e (covered e w mem) _ (binding e)) written).2.2
    apply WP.spec_mono good
    rintro _ ⟨out,rfl,same⟩; simp [covered,same]
  · apply WP.spec_mono (incomplete writes binding codec written covered)
    rintro _ rfl; simp [covered]

-- Any collection of (revision,path) selections, including tips since deleted or rewritten
-- and arbitrary ancestors through any merge parent. Git availability is a separate premise.
open Publication

theorem git_equivalence {I : Type} (revision : I → Oid) (chain : I → Chain W) (data : I → Buffer)
    (parents : Oid → List Oid) (log : List Entry) (supplied : I → Prop)
    (signed : List Entry → Oid → Entry → Prop) (s : State) (empty : ∀ branch, s.heads branch = none)
    (written : ∀ i, Written pack limit (chain i) (data i))
    (published : ∀ i, ∃ (a b : List Entry) (t : State) (branch : Ref) (tip : Oid),
      log = a ++ b ∧ Run signed [] s a t ∧ t.heads branch = some tip ∧
      ImportWalk.Reach parents tip (revision i)) :
    (∀ i, Covered parents log (revision i)) ∧
    ((∀ i, supplied i → read unpack (lookupSlot body) (chain i) ⦃ r =>
       ∃ out, r = some out ∧ out.val = (data i).val ⦄) ↔
     ∀ i, supplied i → Supplies body (chain i)) := by
  constructor
  · intro i
    obtain ⟨a,b,t,branch,tip,rfl,run,head,reach⟩ := published i
    exact ⟨tip,(retains_historical_tip run head).resolve_left (by simp [empty]),reach⟩
  constructor
  · intro reads i available
    obtain ⟨_,⟨out,rfl,_⟩,no,_⟩ := WP.spec_exists (WP.spec_and (reads i available)
      (exact_read writes binding codec (written i)))
    by_contra gap
    cases no.mpr gap
  · intro cover i available
    exact (preservation pack unpack secret codec (lookupSlot body)
      (fun e w mem => exported_slot writes e (cover i available e w mem) _ (binding e)) (written i)).2.2

end Disaster
