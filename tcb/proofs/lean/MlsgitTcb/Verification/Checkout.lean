module
public import MlsgitTcb.Verification.Preservation
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb Preservation

namespace Checkout

-- Per-path slots model HEAD, index stages, stash and other retained snapshots.
-- Git chooses which slots to copy. Reading and staging cross the representation boundary.
inductive Op where
  | edit (bytes : Bytes)
  | stage (index : Nat)
  | restore (source : Nat)
  | copy (source dest : Nat)

structure State (α : Type) where
  slots : Nat → α
  disk : Bytes

def plain (s : State Bytes) : Op → State Bytes
  | .edit b => {s with disk := b}
  | .stage i => {s with slots := Function.update s.slots i s.disk}
  | .restore i => {s with disk := s.slots i}
  | .copy i j => {s with slots := Function.update s.slots j (s.slots i)}

variable {Wire : Type} (pack : Std.U64 → Payload → Wire) (limit : Nat)
  (unpack : Bytes → Std.U64 → Wire → Option Payload) (secret : Std.U64 → Bytes)
  (lookup : Std.U64 → RustM (Option Bytes))

abbrev Chain (Wire : Type) := List (Std.U64 × Wire)

def Represents (c : Chain Wire) (b : Bytes) : Prop :=
  (∀ e w, (e,w) ∈ c → lookup e ⦃ k => k = some (secret e) ⦄) ∧
  ∃ data : Buffer, Written pack limit c data ∧ data.val = b

def Agrees (s : State (Chain Wire)) (p : State Bytes) :=
  s.disk = p.disk ∧ ∀ i, Represents pack limit secret lookup (s.slots i) (p.slots i)

-- No statement about operations that Git aborts. Staging may preserve the existing blob
-- or use a fresh validated representation. Restore uses the decoder, not the spec bytes.
inductive Step : State (Chain Wire) → Op → State (Chain Wire) → Prop where
  | edit (s b) : Step s (.edit b) {s with disk := b}
  | copy (s i j) : Step s (.copy i j) {s with slots := Function.update s.slots j (s.slots i)}
  | restore (s i out) (decoded : read unpack lookup (s.slots i) = ok (some out)) :
      Step s (.restore i) {s with disk := out.val}
  | stage (s i c) (encoded : Represents pack limit secret lookup c s.disk) :
      Step s (.stage i) {s with slots := Function.update s.slots i c}
  | reuse (s i old raw disk) (decoded : read unpack lookup (s.slots i) = ok (some old))
      (actual : disk.val = s.disk)
      (action : protocol.worktree_action false disk raw old = ok .Reuse) : Step s (.stage i) s

variable {pack limit unpack secret lookup}

theorem refines (codec : ∀ e payload, unpack (secret e) e (pack e payload) = some payload)
    {s t : State (Chain Wire)} {p : State Bytes} {op : Op}
    (same : Agrees pack limit secret lookup s p)
    (step : Step pack limit unpack secret lookup s op t) :
    Agrees pack limit secret lookup t (plain p op) := by
  have decode (i : Nat) (out : Buffer) (decoded : read unpack lookup (s.slots i) = ok (some out)) :
      out.val = p.slots i := by
    obtain ⟨cover,data,written,eq⟩ := same.2 i
    have h := (preservation pack unpack secret codec lookup cover written).2.2
    rw [decoded,WP.spec_ok] at h
    obtain ⟨_,h,bytes⟩ := h
    cases h; exact bytes.trans eq
  cases step with
  | edit => exact ⟨rfl,same.2⟩
  | restore i out decoded => exact ⟨decode i out decoded,same.2⟩
  | copy i j =>
    refine ⟨same.1,?_⟩
    intro k; by_cases eq : k = j <;> simp [plain,eq,same.2]
  | stage i c encoded =>
    refine ⟨same.1,?_⟩
    rw [same.1] at encoded
    intro k; by_cases eq : k = i <;> simp [plain,eq,same.2,encoded]
  | reuse i old raw disk decoded actual action =>
    have valid := checkout false disk raw old
    rw [action,WP.spec_ok] at valid
    have he : p.disk = p.slots i := same.1.symm.trans (actual.symm.trans (valid.trans (decode i old decoded)))
    refine ⟨same.1,?_⟩
    simp [plain,he,same.2]

inductive Trace (move : State (Chain Wire) → Op → State (Chain Wire) → Prop) :
    State (Chain Wire) → List Op → State (Chain Wire) → Prop where
  | stop {s} : Trace move s [] s
  | more {s t u op rest} : move s op t → Trace move t rest u → Trace move s (op :: rest) u

theorem observational_equivalence (codec : ∀ e payload, unpack (secret e) e (pack e payload) = some payload)
    {s t : State (Chain Wire)} {p : State Bytes} {ops : List Op}
    (same : Agrees pack limit secret lookup s p)
    (trace : Trace (Step pack limit unpack secret lookup) s ops t) :
    Agrees pack limit secret lookup t (ops.foldl plain p) := by
  induction trace generalizing p with
  | stop => exact same
  | more h _ ih => exact ih (refines codec same h)

end Checkout
