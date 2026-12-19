module
public import MlsgitTcb.Verification.ProofObligations
@[expose] public section

open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow mlsgit_tcb
open MlsgitTcb.Verification

namespace Primitives

def IsLowerHex (b : Std.U8) : Prop :=
  (48 ≤ b.val ∧ b.val ≤ 57) ∨ (97 ≤ b.val ∧ b.val ≤ 102)

def hexVal (b : Std.U8) : Option Nat :=
  if 48 ≤ b.val ∧ b.val ≤ 57 then some (b.val - 48)
  else if 97 ≤ b.val ∧ b.val ≤ 102 then some (b.val - 97 + 10)
  else if 65 ≤ b.val ∧ b.val ≤ 70 then some (b.val - 65 + 10)
  else none

-- Exact iff characterization of the extracted hex nibble parser.
theorem hex_nibble_iff (b : Std.U8) :
    aead.hex_nibble b ⦃ r =>
      match hexVal b with
      | some n => ∃ v, r = core.result.Result.Ok v ∧ v.val = n ∧ v.val < 16
      | none => r = core.result.Result.Err (toStr "invalid hex character") ⦄ := by
  unfold aead.hex_nibble hexVal
  have h1 : (48#u8 ≤ b) ↔ 48 ≤ b.val := Iff.rfl
  have h2 : (b ≤ 57#u8) ↔ b.val ≤ 57 := Iff.rfl
  have h3 : (97#u8 ≤ b) ↔ 97 ≤ b.val := Iff.rfl
  have h4 : (b ≤ 102#u8) ↔ b.val ≤ 102 := Iff.rfl
  have h5 : (65#u8 ≤ b) ↔ 65 ≤ b.val := Iff.rfl
  have h6 : (b ≤ 70#u8) ↔ b.val ≤ 70 := Iff.rfl
  split_ifs
  all_goals
    first
    | (exfalso; simp only [h1, h2, h3, h4, h5, h6] at *; omega)
    | (apply (WP.spec_ok _).mpr; rfl)
    | step*

private theorem bv8_shift4_or :
    ∀ a b : BitVec 8, a.toNat < 16 → b.toNat < 16 → ((a <<< 4) ||| b).toNat = a.toNat * 16 + b.toNat := by
  decide

private theorem u8_shift4_or_val (hi lo i5 i6 : Std.U8)
    (hhi : hi.val < 16) (hlo : lo.val < 16)
    (h5 : i5.bv = hi.bv <<< 4) (h6 : i6.bv = i5.bv ||| lo.bv) :
    i6.val = hi.val * 16 + lo.val := by
  change i6.bv.toNat = hi.bv.toNat * 16 + lo.bv.toNat
  rw [h6, h5]
  exact bv8_shift4_or hi.bv lo.bv hhi hlo

private theorem repeat_u8_32_ok :
    core.array.repeat 32#usize core.U8.Insts.CoreCloneClone 0#u8 ⦃ _ => True ⦄ := by
  have hmap : ∀ n, ((List.replicate n (0#u8)).mapM core.U8.Insts.CoreCloneClone.clone) =
      ok (List.replicate n (0#u8)) := by
    intro n
    induction n with
    | zero => rfl
    | succ k ih =>
      simp only [List.replicate_succ, List.mapM_cons]
      have hc : core.U8.Insts.CoreCloneClone.clone 0#u8 = ok 0#u8 := rfl
      rw [hc, ih]
      simp [Bind.bind, pure, bind_ok]
  have hgo : ∀ (k : Nat) (s : Slice Std.U8), k ≤ s.val.length →
      rust_primitives.slice.array_from_fn_go
        (core.array.repeat.closure.Insts.CoreOpsFunctionFnMutTupleUsizeT 32#usize core.U8.Insts.CoreCloneClone)
        (s : core.array.repeat.closure Std.U8 32#usize) k
        ⦃ p => p.1.length = k ∧ (p.2 : Slice Std.U8).val.length = s.val.length - k ⦄ := by
    intro k
    induction k with
    | zero => intro s _; simp [rust_primitives.slice.array_from_fn_go]
    | succ m ih =>
      intro s hs
      simp only [rust_primitives.slice.array_from_fn_go]
      apply WP.spec_bind (ih s (by omega))
      rintro ⟨xs, rem⟩ ⟨hxs, hrem⟩
      dsimp only at hxs hrem ⊢
      have hpos : 0 < (rem : Slice Std.U8).val.length := by omega
      have hstep : core.array.repeat.closure.Insts.CoreOpsFunctionFnMutTupleUsizeT.call_mut
          core.U8.Insts.CoreCloneClone rem ⟨BitVec.ofNat _ m⟩ =
          ok ((rem : Slice Std.U8).val[0]'hpos,
            (Slice.from ((rem : Slice Std.U8).val.take 0 ++ (rem : Slice Std.U8).val.drop 1)
              (by simp; scalar_tac) : core.array.repeat.closure Std.U8 32#usize)) := by
        unfold core.array.repeat.closure.Insts.CoreOpsFunctionFnMutTupleUsizeT.call_mut
          rust_primitives.sequence.seq_remove
        erw [dite_eq_left_of_eq_true (eq_true hpos)]
        exact bind_ok _ _
      erw [hstep, bind_ok, WP.spec_ok]
      refine ⟨by simp [hxs], ?_⟩
      change (Slice.from _ _).val.length = _
      rw [Slice.from_val]; simp; omega
  unfold core.array.repeat rust_primitives.sequence.seq_create
  have h32 : (32#usize : Std.Usize).val = 32 := rfl
  have hlen : (List.replicate 31 (0#u8) ++ [0#u8]).length ≤ Std.Usize.max := by simp; scalar_tac
  simp only [h32, show ¬(32 = 0) by decide, ↓reduceIte, hmap 31]
  change (do let s ← if h : (List.replicate 31 (0#u8) ++ [0#u8]).length ≤ Std.Usize.max
                     then ok (Slice.from (List.replicate 31 (0#u8) ++ [0#u8]) h) else fail .panic
             rust_primitives.slice.array_from_fn 32#usize _ s) ⦃ _ => True ⦄
  rw [dite_eq_left_of_eq_true (eq_true hlen), bind_ok]
  unfold rust_primitives.slice.array_from_fn
  apply WP.spec_bind (hgo 32 (Slice.from (List.replicate 31 0#u8 ++ [0#u8]) hlen)
    (by rw [Slice.from_val]; simp))
  rintro ⟨xs, _⟩ ⟨hxs, _⟩
  simp only [h32, hxs, ↓reduceDIte, WP.spec_ok]

def DecodesPair (hex : List Std.U8) (out : List Std.U8) (j : Nat) : Prop :=
  ∃ b0 b1 a b v,
    hex[2 * j]? = some b0 ∧ hex[2 * j + 1]? = some b1 ∧
    hexVal b0 = some a ∧ hexVal b1 = some b ∧
    out[j]? = some v ∧ v.val = a * 16 + b

def ValidPair (hex : List Std.U8) (j : Nat) : Prop :=
  ∃ b0 b1, hex[2 * j]? = some b0 ∧ hex[2 * j + 1]? = some b1 ∧
    (hexVal b0).isSome ∧ (hexVal b1).isSome

private theorem parse_hex_32_loop_exact
    (hex : Slice Std.U8) (out : Array Std.U8 32#usize) (ok1 : Bool) (i : Std.Usize)
    (hhex : hex.length = 64) (hi : i.val ≤ 32)
    (hinv : (ok1 = true ↔ ∀ j < i.val, ValidPair hex.val j) ∧
      (ok1 = true → ∀ j < i.val, DecodesPair hex.val out.val j)) :
    aead.parse_hex_32_loop hex out ok1 i ⦃ res =>
      (res.2 = true ↔ ∀ j < 32, ValidPair hex.val j) ∧
      (res.2 = true → ∀ j < 32, DecodesPair hex.val res.1.val j) ⦄ := by
  have hlen : hex.val.length = 64 := hhex
  unfold aead.parse_hex_32_loop
  apply loop.spec_decr_nat
    (measure := fun (_, _, idx) => 32 - idx.val)
    (inv := fun (o, fl, idx) => idx.val ≤ 32 ∧
      (fl = true ↔ ∀ j < idx.val, ValidPair hex.val j) ∧
      (fl = true → ∀ j < idx.val, DecodesPair hex.val o.val j))
  · intro ⟨o, fl, idx⟩ ⟨hle, hok, hvals⟩
    unfold aead.parse_hex_32_loop.body
    by_cases hlt : idx < 32#usize
    · simp only [hlt, ↓reduceIte]
      have hidx : idx.val < 32 := by scalar_tac
      step as ⟨i1, hi1⟩
      have hi1eq : i1.val = 2 * idx.val := by scalar_tac
      step as ⟨b0, _, hb0⟩
      apply WP.spec_bind (hex_nibble_iff b0)
      intro r0 hr0
      step as ⟨i3, hi3⟩
      have hi3eq : i3.val = 2 * idx.val + 1 := by scalar_tac
      step as ⟨b1, _, hb1⟩
      apply WP.spec_bind (hex_nibble_iff b1)
      intro r1 hr1
      have hg0 : hex.val[2 * idx.val]? = some b0 := by
        rw [← hi1eq, List.getElem?_eq_getElem (by omega), hb0]
      have hg1 : hex.val[2 * idx.val + 1]? = some b1 := by
        rw [← hi3eq, List.getElem?_eq_getElem (by omega), hb1]
      cases hv0 : hexVal b0 with
      | none =>
        rw [hv0] at hr0; subst hr0
        simp only [bind_ok]
        step as ⟨next, hnext⟩
        refine ⟨by scalar_tac, ⟨by simp, fun all => ?_⟩, by simp, by scalar_tac⟩
        obtain ⟨x0, _, hx0, _, hsome, _⟩ := all idx.val (by scalar_tac)
        rw [hg0] at hx0; cases hx0; rw [hv0] at hsome; simp at hsome
      | some a =>
        rw [hv0] at hr0
        obtain ⟨vh, rfl, hva, hvhlt⟩ := hr0
        cases hv1 : hexVal b1 with
        | none =>
          rw [hv1] at hr1; subst hr1
          simp only [bind_ok]
          step as ⟨next, hnext⟩
          refine ⟨by scalar_tac, ⟨by simp, fun all => ?_⟩, by simp, by scalar_tac⟩
          obtain ⟨_, x1, _, hx1, _, hsome⟩ := all idx.val (by scalar_tac)
          rw [hg1] at hx1; cases hx1; rw [hv1] at hsome; simp at hsome
        | some b =>
          rw [hv1] at hr1
          obtain ⟨vl, rfl, hvb, hvllt⟩ := hr1
          step as ⟨i5, _, hi5⟩
          step as ⟨i6, _, hi6⟩
          have hbyte : i6.val = vh.val * 16 + vl.val :=
            u8_shift4_or_val vh vl i5 i6 hvhlt hvllt hi5 hi6
          step as ⟨o', ho'⟩
          step as ⟨next, hnext⟩
          refine ⟨by scalar_tac, ?_, ?_, by scalar_tac⟩
          · constructor
            · intro hfl j hj
              by_cases eq : j = idx.val
              · subst j; exact ⟨b0, b1, hg0, hg1, by simp [hv0], by simp [hv1]⟩
              · exact hok.mp hfl j (by scalar_tac)
            · intro all
              exact hok.mpr fun j hj => all j (by scalar_tac)
          · intro hfl j hj
            have holen : o.val.length = 32 := o.property
            have hsetval : o'.val = o.val.set idx.val i6 := by
              rw [ho']; simp
            by_cases eq : j = idx.val
            · subst j
              refine ⟨b0, b1, a, b, i6, hg0, hg1, hv0, hv1, ?_, by rw [hbyte, hva, hvb]⟩
              rw [hsetval, List.getElem?_set_self (by omega)]
            · obtain ⟨x0, x1, a', b', v', h0, h1, ha', hb', hv', hval'⟩ := hvals hfl j (by scalar_tac)
              refine ⟨x0, x1, a', b', v', h0, h1, ha', hb', ?_, hval'⟩
              rw [hsetval, List.getElem?_set_ne (by omega), hv']
    · simp only [hlt, ↓reduceIte]
      have heq : idx.val = 32 := by scalar_tac
      apply (WP.spec_ok _).mpr
      rw [heq] at hok hvals
      exact ⟨hok, hvals⟩
  · exact ⟨hi, hinv.1, hinv.2⟩

-- Full functional correctness of extracted `aead::parse_hex_32`.
theorem parse_hex_32_correct (hex : Slice Std.U8) :
    aead.parse_hex_32 hex ⦃ r =>
      ((∃ out, r = core.result.Result.Ok out) ↔
        (hex.length = 64 ∧ ∀ b ∈ hex.val, (hexVal b).isSome)) ∧
      ∀ out, r = core.result.Result.Ok out →
        ∀ j < 32, DecodesPair hex.val out.val j ⦄ := by
  unfold aead.parse_hex_32
  step as ⟨len, hlen⟩
  by_cases h64 : (len != 64#usize) = true
  · simp only [h64, ↓reduceIte, WP.spec_ok]
    have hne : hex.length ≠ 64 := by simp only [bne_iff_ne] at h64; scalar_tac
    refine ⟨⟨?_, ?_⟩, ?_⟩
    · rintro ⟨_, h⟩; cases h
    · rintro ⟨eq, _⟩; exact False.elim (hne eq)
    · intro _ h; cases h
  · simp only [h64, Bool.false_eq_true, ↓reduceIte]
    have heq : hex.length = 64 := by simp only [bne_iff_ne] at h64; scalar_tac
    have hval : hex.val.length = 64 := heq
    apply WP.spec_bind repeat_u8_32_ok
    intro zero _
    have hloop := parse_hex_32_loop_exact hex zero true 0#usize heq (by scalar_tac)
      ⟨by simp, fun _ _ hj => by have : (0#usize : Std.Usize).val = 0 := rfl; omega⟩
    apply WP.spec_bind hloop
    rintro ⟨out1, ok1⟩ ⟨hok, hvals⟩
    cases ok1 with
    | false =>
      change ok (core.result.Result.Err _) ⦃ _ => _ ⦄
      rw [WP.spec_ok]
      refine ⟨⟨?_, ?_⟩, ?_⟩
      · rintro ⟨_, h⟩; cases h
      · rintro ⟨_, all⟩
        have t : true = false := (hok.mpr fun j hj => by
          refine ⟨hex.val[2 * j]'(by omega), hex.val[2 * j + 1]'(by omega),
            List.getElem?_eq_getElem (by omega), List.getElem?_eq_getElem (by omega),
            all _ (List.getElem_mem _), all _ (List.getElem_mem _)⟩).symm
        cases t
      · intro _ h; cases h
    | true =>
      change ok (core.result.Result.Ok out1) ⦃ _ => _ ⦄
      rw [WP.spec_ok]
      refine ⟨⟨fun _ => ⟨heq, ?_⟩, fun _ => ⟨out1, rfl⟩⟩, fun out e => ?_⟩
      · intro b hb
        obtain ⟨k, hk, rfl⟩ := List.mem_iff_getElem.mp hb
        obtain ⟨x0, x1, hx0, hx1, hs0, hs1⟩ := hok.mp rfl (k / 2) (by omega)
        by_cases even : k % 2 = 0
        · have : 2 * (k / 2) = k := by omega
          rw [this, List.getElem?_eq_getElem hk] at hx0; cases hx0; exact hs0
        · have : 2 * (k / 2) + 1 = k := by omega
          rw [this, List.getElem?_eq_getElem hk] at hx1; cases hx1; exact hs1
      · cases e
        exact hvals rfl

private theorem oid_closure_spec (b : Std.U8) :
    seal.is_valid_git_oid_bytes.closure.Insts.CoreOpsFunctionFnMutTupleShared0U8Bool.call_mut () b
      ⦃ r => r.1 = true ↔ IsLowerHex b ⦄ := by
  unfold seal.is_valid_git_oid_bytes.closure.Insts.CoreOpsFunctionFnMutTupleShared0U8Bool.call_mut IsLowerHex
  split_ifs <;> apply (WP.spec_ok _).mpr <;> constructor <;> intro h <;> scalar_tac

private theorem list_cons_zero_drop {α : Type} (l : List α) (h : 0 < l.length) :
    l = (l[0]'h) :: l.drop 1 := by
  cases l with
  | nil => simp at h
  | cons x xs => rfl

private theorem oid_iter_all_spec (it : Slice Std.U8) :
    core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.all
      seal.is_valid_git_oid_bytes.closure.Insts.CoreOpsFunctionFnMutTupleShared0U8Bool it ()
      ⦃ r => r.1 = true ↔ ∀ b ∈ it.val, IsLowerHex b ⦄ := by
  change core.iter.traits.iterator.iter_all
    (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT Std.U8)
    seal.is_valid_git_oid_bytes.closure.Insts.CoreOpsFunctionFnMutTupleShared0U8Bool it () ⦃ _ => _ ⦄
  unfold core.iter.traits.iterator.iter_all core.iter.traits.iterator.iter_all_loop
  apply loop.spec_decr_nat
    (measure := fun (cur, _) => (cur : Slice Std.U8).val.length)
    (inv := fun (cur, _) => (∀ b ∈ it.val, IsLowerHex b) ↔ (∀ b ∈ (cur : Slice Std.U8).val, IsLowerHex b))
  · rintro ⟨cur, ⟨⟩⟩ hinv
    dsimp only at hinv ⊢
    unfold core.iter.traits.iterator.iter_all_loop.body
      core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT
      seal.is_valid_git_oid_bytes.closure.Insts.CoreOpsFunctionFnMutTupleShared0U8Bool
      core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next
      rust_primitives.sequence.seq_len
    dsimp only
    simp only [bind_ok]
    split_ifs with empty
    · have hnil : (cur : Slice Std.U8).val = [] := List.eq_nil_of_length_eq_zero (by scalar_tac)
      rw [bind_ok]
      exact (WP.spec_ok _).mpr (by simp [hinv, hnil])
    · have hpos : 0 < (cur : Slice Std.U8).val.length := by scalar_tac
      have hrem : rust_primitives.sequence.seq_remove cur 0#usize =
          ok ((cur : Slice Std.U8).val[0]'hpos,
            (Slice.from ((cur : Slice Std.U8).val.take 0 ++ (cur : Slice Std.U8).val.drop 1)
              (by simp; scalar_tac) : core.slice.iter.Iter Std.U8)) := by
        unfold rust_primitives.sequence.seq_remove
        exact dite_eq_left_of_eq_true (eq_true hpos)
      erw [hrem, bind_ok, bind_ok]
      apply WP.spec_bind (oid_closure_spec _)
      rintro ⟨okb, ⟨⟩⟩ hokb
      dsimp only at hokb ⊢
      have hsplit := list_cons_zero_drop (cur : Slice Std.U8).val hpos
      cases okb with
      | true =>
        change ok (ControlFlow.cont _) ⦃ _ => _ ⦄
        apply (WP.spec_ok _).mpr
        have hhead : IsLowerHex ((cur : Slice Std.U8).val[0]'hpos) := hokb.mp rfl
        have hbound : ((cur : Slice Std.U8).val.take 0 ++ (cur : Slice Std.U8).val.drop 1).length ≤ Std.Usize.max := by
          simp only [List.take_zero, List.nil_append, List.length_drop]
          exact Nat.le_trans (Nat.sub_le _ 1) (cur : Slice Std.U8).property
        have htail : (Slice.from ((cur : Slice Std.U8).val.take 0 ++ (cur : Slice Std.U8).val.drop 1)
            hbound).val = (cur : Slice Std.U8).val.drop 1 := by
          rw [Slice.from_val]; simp only [List.take_zero, List.nil_append]
        refine ⟨?_, ?_⟩
        · change (∀ b ∈ it.val, IsLowerHex b) ↔ (∀ b ∈ (Slice.from _ _).val, IsLowerHex b)
          rw [hinv, htail]
          constructor
          · intro all b hb; exact all b (List.mem_of_mem_drop hb)
          · intro rest b hb
            rw [hsplit] at hb
            rcases List.mem_cons.mp hb with rfl | hmem
            · exact hhead
            · exact rest b hmem
        · change (Slice.from _ _).val.length < (cur : Slice Std.U8).val.length
          rw [htail, List.length_drop]; omega
      | false =>
        change ok (ControlFlow.done _) ⦃ _ => _ ⦄
        apply (WP.spec_ok _).mpr
        constructor
        · intro h; cases h
        · intro all
          have hmem : (cur : Slice Std.U8).val[0]'hpos ∈ (cur : Slice Std.U8).val := List.getElem_mem hpos
          exact False.elim (Bool.false_ne_true (hokb.mpr (hinv.mp all _ hmem)))
  · exact Iff.rfl

private theorem slice_iter_ok (oid : Slice Std.U8) :
    core.slice.Slice.iter oid ⦃ it => (it : Slice Std.U8) = oid ⦄ := by
  change (do let s1 ← ok (oid : core.slice.iter.Iter Std.U8); ok s1) ⦃ _ => _ ⦄
  rw [bind_ok]
  exact (WP.spec_ok (oid : core.slice.iter.Iter Std.U8)).mpr rfl

-- Exact iff soundness of extracted `seal::is_valid_git_oid_bytes` (SHA-1 and SHA-256).
theorem is_valid_git_oid_bytes_iff (oid : Slice Std.U8) :
    seal.is_valid_git_oid_bytes oid ⦃ r =>
      r = true ↔ (oid.length = 40 ∨ oid.length = 64) ∧ ∀ b ∈ oid.val, IsLowerHex b ⦄ := by
  unfold seal.is_valid_git_oid_bytes
  step as ⟨len, hlen⟩
  by_cases h40 : len = 40#usize
  · simp only [h40, ↓reduceIte]
    have eq40 : oid.length = 40 := by scalar_tac
    apply WP.spec_bind (slice_iter_ok oid)
    intro it hit
    apply WP.spec_bind (oid_iter_all_spec it)
    rintro ⟨b, _⟩ hb
    rw [hit] at hb
    simp [eq40, hb]
  · simp only [h40, ↓reduceIte]
    by_cases h64 : len = 64#usize
    · simp only [h64, ↓reduceIte]
      have eq64 : oid.length = 64 := by scalar_tac
      apply WP.spec_bind (slice_iter_ok oid)
      intro it hit
      apply WP.spec_bind (oid_iter_all_spec it)
      rintro ⟨b, _⟩ hb
      rw [hit] at hb
      simp [eq64, hb]
    · simp only [h64, ↓reduceIte, WP.spec_ok]
      have ne40 : oid.length ≠ 40 := by intro h; apply h40; apply UScalar.eq_of_val_eq; scalar_tac
      have ne64 : oid.length ≠ 64 := by intro h; apply h64; apply UScalar.eq_of_val_eq; scalar_tac
      simp [ne40, ne64]

end Primitives
