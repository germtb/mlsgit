module
public import MlsgitTcb.Verification.Preservation
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow mlsgit_tcb MlsgitTcb.Verification

namespace Preservation
abbrev Body := alloc.vec.Vec Std.U8

private theorem write_slot (body : Body) (secret : Buffer) (size : secret.length = 32)
    (space : body.length + 32 ≤ Std.Usize.max) :
    protocol.append_archive_key_loop body secret 0#usize ⦃ r => r.val = body.val ++ secret.val ⦄ := by
  unfold protocol.append_archive_key_loop
  apply loop.spec_decr_nat (measure := fun (_,i) => 32 - i.val)
    (inv := fun (v,i) => v.val ++ secret.val.drop i.val = body.val ++ secret.val)
  · intro ⟨v,i⟩ inv
    dsimp only at inv ⊢
    unfold protocol.append_archive_key_loop.body
    by_cases lt : i < 32#usize
    · simp only [lt, ↓reduceIte]
      step as ⟨k,_,hk⟩
      rw [List.drop_eq_getElem_cons (show i.val < secret.val.length by scalar_tac), ← hk] at inv
      have room : v.length + 1 ≤ Std.Usize.max := by
        have h := congrArg List.length inv
        simp only [List.length_append,List.length_cons,List.length_drop] at h
        simp only [Slice.length] at *; omega
      step as ⟨v',_,hv⟩
      step as ⟨next,hn⟩
      exact ⟨by simpa [hv,hn] using inv, by scalar_tac⟩
    · simp only [lt, ↓reduceIte, WP.spec_ok]
      simpa [List.drop_eq_nil_of_le (show secret.val.length ≤ i.val by scalar_tac)] using inv
  · simp

def CanAppend (body : Body) (e : Std.U64) (key computed expected : Buffer) : Prop :=
  body.length = e.val * 32 ∧ body.length + 32 ≤ Std.Usize.max ∧ key.length = 32 ∧
    expected.length = 32 ∧ computed.val = expected.val

theorem append_spec (body : Body) (e : Std.U64) (key computed expected : Buffer) :
    protocol.append_archive_key body e key computed expected ⦃ r =>
      if r.1 then CanAppend body e key computed expected ∧ r.2.val = body.val ++ key.val
      else ¬ CanAppend body e key computed expected ∧ r.2 = body ⦄ := by
  unfold protocol.append_archive_key
  step as ⟨len,hl⟩
  step as ⟨rem,hr⟩
  by_cases bad : (rem != 0#usize) = true
  · simp only [bad, ↓reduceIte, WP.spec_ok, Bool.false_eq_true, CanAppend]
    exact ⟨fun h => by have := h.1; scalar_tac, trivial⟩
  simp only [bad, Bool.false_eq_true, ↓reduceIte]
  step as ⟨n,hn⟩
  step as ⟨m,hm⟩
  have mv : m.val = n.val := by
    rw [hm]; exact usize_cast_u64_val n
  by_cases gap : (m != e) = true
  · simp only [gap, ↓reduceIte, WP.spec_ok, Bool.false_eq_true, CanAppend]
    exact ⟨fun h => by have := h.1; scalar_tac, trivial⟩
  simp only [gap, Bool.false_eq_true, ↓reduceIte]
  have eq : body.length = e.val * 32 := by scalar_tac
  have maxVal : core.num.Usize.MAX.val = Std.Usize.max := rfl
  step as ⟨limit,hlimit⟩
  by_cases large : len > limit
  · simp only [large, ↓reduceIte, WP.spec_ok, Bool.false_eq_true, CanAppend]
    exact ⟨fun h => by have := h.2.1; scalar_tac, trivial⟩
  simp only [large, ↓reduceIte]
  have space : body.length + 32 ≤ Std.Usize.max := by scalar_tac
  step as ⟨width,hw⟩
  by_cases short : (width != 32#usize) = true
  · simp only [short, ↓reduceIte, WP.spec_ok, Bool.false_eq_true, CanAppend]
    exact ⟨fun h => by have := h.2.2.1; scalar_tac, trivial⟩
  simp only [short, Bool.false_eq_true, ↓reduceIte]
  have size : key.length = 32 := by scalar_tac
  step as ⟨digest,hd⟩
  by_cases invalid : (digest != 32#usize) = true
  · simp only [invalid, ↓reduceIte, WP.spec_ok, Bool.false_eq_true, CanAppend]
    exact ⟨fun h => by have := h.2.2.2.1; scalar_tac, trivial⟩
  simp only [invalid, Bool.false_eq_true, ↓reduceIte]
  apply WP.spec_bind (same computed expected)
  intro matchesKey valid
  cases matchesKey with
  | false => simp [CanAppend, ← valid]
  | true =>
    apply WP.spec_bind (write_slot body key size space)
    intro out written
    exact (WP.spec_ok _).mpr ⟨⟨eq,space,size,by scalar_tac,valid.mp rfl⟩,written⟩

-- Only commitment computation and signed-chain lookup remain outside the extracted writer.
inductive Export (commit : Nat → Bytes → Bytes) (expected : Nat → Bytes) : Body → Prop where
  | empty {body : Body} : body.val = [] → Export commit expected body
  | append {body out : Body} (e : Std.U64) (key digest signed : Buffer) :
      Export commit expected body → digest.val = commit e.val key.val → signed.val = expected e.val →
      protocol.append_archive_key body e key digest signed = ok (true,out) → Export commit expected out

variable {commit : Nat → Bytes → Bytes} {expected : Nat → Bytes}

theorem export_layout {body : Body} (writes : Export commit expected body) :
    ∃ keys : List Key, body.val = serialize keys ∧
      ∀ i k, keys[i]? = some k → commit i k.val = expected i := by
  induction writes with
  | empty h => exact ⟨[],h,by simp⟩
  | @append body out e key digest signed _ computed pinned call ih =>
    obtain ⟨keys,layout,prior⟩ := ih
    have spec := append_spec body e key digest signed
    rw [call, WP.spec_ok] at spec
    obtain ⟨⟨pos,_,width,_,agrees⟩,written⟩ := spec
    have len : keys.length = e.val := by
      have sz : body.length = keys.length * 32 := by
        change body.val.length = _
        rw [layout,archiveSize]
      omega
    let saved : Key := Array.from key.val width
    have bytes : saved.val = key.val := Array.from_val _ _
    refine ⟨keys ++ [saved], ?_, ?_⟩
    · rw [written,layout]; simp [serialize,bytes]
    intro i k atIndex
    by_cases lt : i < keys.length
    · rw [List.getElem?_append_left lt] at atIndex
      exact prior i k atIndex
    rw [List.getElem?_append_right (Nat.le_of_not_lt lt)] at atIndex
    have idx : i = keys.length := by
      obtain ⟨bound,_⟩ := List.getElem?_eq_some_iff.mp atIndex
      simp at bound; omega
    rw [idx,Nat.sub_self] at atIndex
    have eq : saved = k := Option.some.inj atIndex
    rw [← eq, bytes, idx, len, ← computed, agrees, pinned]

-- A covered index is known to exist from size alone. The writer establishes the
-- stored commitment; binding at that epoch identifies the intended key.
theorem exported_slot {body : Body} (writes : Export commit expected body)
    (e : Std.U64) (inRange : e.val * 32 + 32 ≤ body.length)
    (key : Bytes) (binding : ∀ k : Key, commit e.val k.val = expected e.val → k.val = key) :
    lookupSlot body e ⦃ r => r = some key ⦄ := by
  obtain ⟨keys,layout,verified⟩ := export_layout writes
  change e.val * 32 + 32 ≤ body.val.length at inRange
  rw [layout, archiveSize] at inRange
  have lt : e.val < keys.length := by omega
  have atIndex := List.getElem?_eq_getElem lt
  rw [← binding _ (verified _ _ atIndex)]
  exact slot_roundtrip keys body layout e _ atIndex

end Preservation
