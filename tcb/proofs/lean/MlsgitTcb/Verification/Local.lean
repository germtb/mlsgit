module
public import MlsgitTcb.Verification.Checkout
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM Preservation

namespace LocalPreservation

-- Retained generations, not merely the one currently used for signing.
variable {Wire : Type}
abbrev Lookup := Std.U64 → RustM (Option Bytes)
structure State (Wire : Type) where
  profiles : Nat → Option Lookup
  index : Nat → Bytes ⊕ Checkout.Chain Wire
  disk : Nat → Bytes

variable (pack : Std.U64 → Payload → Wire) (limit : Nat) (secret : Std.U64 → Bytes)

def Has (s : State Wire) (chain : Checkout.Chain Wire) :=
  ∃ id keys, s.profiles id = some keys ∧ ∀ e w, (e,w) ∈ chain → keys e ⦃ k => k = some (secret e) ⦄

def Represents (s : State Wire) (i : Nat) (bytes : Bytes) :=
  s.index i = .inl bytes ∨ ∃ chain data, s.index i = .inr chain ∧
    Written pack limit chain data ∧ data.val = bytes ∧ Has secret s chain

-- Each crash recovers the prior image or one complete atomic step. A request,
-- denied Welcome or interrupted write can leave an independent extra generation.
inductive Step : State Wire → State Wire → Prop where
  | abort (s) : Step s s
  | enroll (s : State Wire) (id : Nat) (keys : Lookup) (fresh : s.profiles id = none) :
    Step s {s with profiles := Function.update s.profiles id (some keys)}
  | migrate (s : State Wire) (replacement : Nat → Bytes ⊕ Checkout.Chain Wire)
      (valid : ∀ i, replacement i = s.index i ∨ ∃ (data : Buffer) (chain : Checkout.Chain Wire),
        s.index i = .inl data.val ∧ replacement i = .inr chain ∧
        Written pack limit chain data ∧ Has secret s chain) : Step s {s with index := replacement}

variable {pack limit secret}

theorem retained {first last : State Wire}
    (trace : Relation.ReflTransGen (Step pack limit secret) first last) :
    first.disk = last.disk ∧ (∀ id k, first.profiles id = some k → last.profiles id = some k) ∧
    ∀ i b, Represents pack limit secret first i b → Represents pack limit secret last i b := by
  induction trace with
  | refl => exact ⟨rfl, fun _ _ h => h, fun _ _ h => h⟩
  | @tail s _ _ step ih =>
    obtain ⟨disk, old, represented⟩ := ih
    cases step with
    | abort => exact ⟨disk, old, represented⟩
    | enroll id keys fresh =>
      have keep : ∀ i k, s.profiles i = some k → Function.update s.profiles id (some keys) i = some k := by
        intro i k prior
        by_cases eq : i = id
        · subst i; simp [fresh] at prior
        · simpa [eq] using prior
      refine ⟨disk, fun i k h => keep i k (old i k h), ?_⟩
      intro i b h
      rcases represented i b h with plain | ⟨c,d,slot,written,bytes,j,k,source,cover⟩
      · exact Or.inl plain
      · exact Or.inr ⟨c,d,slot,written,bytes,j,k,keep j k source,cover⟩
    | migrate replacement valid =>
      refine ⟨disk, old, ?_⟩
      intro i b h
      have now := represented i b h
      rcases valid i with same | ⟨d,c,plain,new,write,cover⟩
      · simpa [Represents, Has, same] using now
      · rcases now with prior | ⟨c',d',prior,_⟩
        · exact Or.inr ⟨c,d,new,write,Sum.inl.inj (plain.symm.trans prior),cover⟩
        · simp [plain] at prior

-- All covered history (not only HEAD) still decodes after any finite sequence.
theorem readable {first last : State Wire} (trace : Relation.ReflTransGen (Step pack limit secret) first last)
    (unpack : Bytes → Std.U64 → Wire → Option Payload)
    (codec : ∀ e payload, unpack (secret e) e (pack e payload) = some payload)
    {c : Checkout.Chain Wire} {data : Buffer} (written : Written pack limit c data) (keys : Has secret first c) :
    ∃ id k, last.profiles id = some k ∧ (read unpack k c ⦃ r => ∃ out, r = some out ∧ out.val = data.val ⦄) := by
  obtain ⟨id,k,old,cover⟩ := keys
  exact ⟨id,k,(retained trace).2.1 id k old,(preservation pack unpack secret codec k cover written).2.2⟩

end LocalPreservation
