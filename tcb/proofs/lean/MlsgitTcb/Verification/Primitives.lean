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

private theorem is_lower_hex_byte_iff (b : Std.U8) :
    seal.is_lower_hex_byte b ⦃ r => r = true ↔ IsLowerHex b ⦄ := by
  unfold seal.is_lower_hex_byte IsLowerHex
  split_ifs <;> apply (WP.spec_ok _).mpr <;> constructor <;> intro h <;> scalar_tac

private theorem is_valid_git_oid_bytes_loop_spec (oid : Slice Std.U8) (n i : Std.Usize)
    (hn : n.val = oid.length) (hi : i.val ≤ oid.length)
    (hprev : ∀ j < i.val, ∀ x, oid.val[j]? = some x → IsLowerHex x) :
    seal.is_valid_git_oid_bytes_loop oid n i ⦃ r =>
      r = true ↔ ∀ b ∈ oid.val, IsLowerHex b ⦄ := by
  unfold seal.is_valid_git_oid_bytes_loop
  apply loop.spec_decr_nat
    (measure := fun idx => oid.length - idx.val)
    (inv := fun idx => idx.val ≤ oid.length ∧
      ∀ j < idx.val, ∀ x, oid.val[j]? = some x → IsLowerHex x)
  · intro idx ⟨hle, hsoFar⟩
    unfold seal.is_valid_git_oid_bytes_loop.body
    by_cases hlt : idx < n
    · simp only [hlt, ↓reduceIte]
      have hidx : idx.val < oid.val.length := by simp [Slice.length] at *; scalar_tac
      step as ⟨b, _, hb⟩
      have hget : oid.val[idx.val]'hidx = b := hb.symm
      apply WP.spec_bind (is_lower_hex_byte_iff b)
      intro okb hokb
      cases okb with
      | true =>
        simp only [↓reduceIte]
        step as ⟨next, hnext⟩
        refine ⟨by scalar_tac, fun j hj x hx => ?_, by scalar_tac⟩
        by_cases eq : j = idx.val
        · subst j
          rw [List.getElem?_eq_getElem hidx, hget] at hx
          cases hx
          exact hokb.mp rfl
        · exact hsoFar j (by scalar_tac) x hx
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
        constructor
        · intro h; cases h
        · intro all
          exact False.elim (Bool.false_ne_true (hokb.mpr (all b (hget ▸ List.getElem_mem hidx))))
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have heq : idx.val = oid.val.length := by simp [Slice.length] at *; scalar_tac
      constructor
      · intro _ b hb
        obtain ⟨j, hj, rfl⟩ := List.mem_iff_getElem.mp hb
        exact hsoFar j (by omega) _ (List.getElem?_eq_getElem hj)
      · intro _; trivial
  · exact ⟨hi, hprev⟩

-- Exact iff soundness of extracted `seal::is_valid_git_oid_bytes` (SHA-1 and SHA-256).
theorem is_valid_git_oid_bytes_iff (oid : Slice Std.U8) :
    seal.is_valid_git_oid_bytes oid ⦃ r =>
      r = true ↔ (oid.length = 40 ∨ oid.length = 64) ∧ ∀ b ∈ oid.val, IsLowerHex b ⦄ := by
  unfold seal.is_valid_git_oid_bytes
  step as ⟨len, hlen⟩
  by_cases h40 : len = 40#usize
  · simp only [h40, ↓reduceIte, bind_ok]
    have eq40 : oid.length = 40 := by scalar_tac
    apply WP.spec_mono (is_valid_git_oid_bytes_loop_spec oid 40#usize 0#usize (by scalar_tac) (by scalar_tac)
      (fun _ hj => by have : (0#usize : Std.Usize).val = 0 := rfl; omega))
    intro r hr
    simp [eq40, hr]
  · simp only [h40, ↓reduceIte]
    by_cases h64 : len = 64#usize
    · simp only [h64, ↓reduceIte, bind_ok]
      have eq64 : oid.length = 64 := by scalar_tac
      apply WP.spec_mono (is_valid_git_oid_bytes_loop_spec oid 64#usize 0#usize (by scalar_tac) (by scalar_tac)
        (fun _ hj => by have : (0#usize : Std.Usize).val = 0 := rfl; omega))
      intro r hr
      simp [eq64, hr]
    · simp only [h64, ↓reduceIte, bind_ok, Bool.false_eq_true, WP.spec_ok]
      have ne40 : oid.length ≠ 40 := by intro h; apply h40; apply UScalar.eq_of_val_eq; scalar_tac
      have ne64 : oid.length ≠ 64 := by intro h; apply h64; apply UScalar.eq_of_val_eq; scalar_tac
      simp [ne40, ne64]

def IsMemberIdByte (b : Std.U8) : Prop :=
  (97 ≤ b.val ∧ b.val ≤ 122) ∨ (65 ≤ b.val ∧ b.val ≤ 90) ∨
  (48 ≤ b.val ∧ b.val ≤ 57) ∨ b.val = 45 ∨ b.val = 95

def IsBadNamePair (b0 b1 : Std.U8) : Prop :=
  (b0.val = 0xc2 ∧ 0x80 ≤ b1.val ∧ b1.val ≤ 0x9f) ∨ (b0.val = 0xd8 ∧ b1.val = 0x9c)

def IsBadNameTriple (b0 b1 b2 : Std.U8) : Prop :=
  b0.val = 0xe2 ∧
  ((b1.val = 0x80 ∧ (b2.val = 0x8e ∨ b2.val = 0x8f ∨ (0xa8 ≤ b2.val ∧ b2.val ≤ 0xae))) ∨
   (b1.val = 0x81 ∧ 0xa6 ≤ b2.val ∧ b2.val ≤ 0xa9))

def SafeNameBytes (xs : List Std.U8) : Prop :=
  (∃ b ∈ xs, b.val ≠ 0x20) ∧
  (∀ b ∈ xs, 0x20 ≤ b.val ∧ b.val ≠ 0x7f) ∧
  (∀ j, (h1 : j + 1 < xs.length) → ¬IsBadNamePair (xs[j]'(by omega)) (xs[j + 1]'h1)) ∧
  (∀ j, (h2 : j + 2 < xs.length) → ¬IsBadNameTriple (xs[j]'(by omega)) (xs[j + 1]'(by omega)) (xs[j + 2]'h2))

private theorem is_member_id_byte_iff (b : Std.U8) :
    protocol.is_member_id_byte b ⦃ r => r = true ↔ IsMemberIdByte b ⦄ := by
  unfold protocol.is_member_id_byte IsMemberIdByte
  split_ifs <;> apply (WP.spec_ok _).mpr <;> constructor <;> intro h <;> scalar_tac

private theorem is_bad_name_pair_iff (b0 b1 : Std.U8) :
    protocol.is_bad_name_pair b0 b1 ⦃ r => r = true ↔ IsBadNamePair b0 b1 ⦄ := by
  unfold protocol.is_bad_name_pair IsBadNamePair
  split_ifs <;> apply (WP.spec_ok _).mpr <;> constructor <;> intro h <;> scalar_tac

private theorem is_bad_name_triple_iff (b0 b1 b2 : Std.U8) :
    protocol.is_bad_name_triple b0 b1 b2 ⦃ r => r = true ↔ IsBadNameTriple b0 b1 b2 ⦄ := by
  unfold protocol.is_bad_name_triple IsBadNameTriple
  split_ifs <;> apply (WP.spec_ok _).mpr <;> constructor <;> intro h
  all_goals
    simp only [bne_iff_ne] at *
    try scalar_tac
    try (rcases h with ⟨_, ⟨_, _ | _ | ⟨_, _⟩⟩ | ⟨_, _, _⟩⟩ <;> scalar_tac)

private theorem is_valid_member_id_bytes_loop_spec (id : Slice Std.U8) (i : Std.Usize)
    (hi : i.val ≤ id.length)
    (hprev : ∀ j < i.val, ∀ x, id.val[j]? = some x → IsMemberIdByte x) :
    protocol.is_valid_member_id_bytes_loop id i ⦃ r =>
      r = true ↔ ∀ b ∈ id.val, IsMemberIdByte b ⦄ := by
  unfold protocol.is_valid_member_id_bytes_loop
  apply loop.spec_decr_nat
    (measure := fun idx => id.length - idx.val)
    (inv := fun idx => idx.val ≤ id.length ∧
      ∀ j < idx.val, ∀ x, id.val[j]? = some x → IsMemberIdByte x)
  · intro idx ⟨hle, hsoFar⟩
    unfold protocol.is_valid_member_id_bytes_loop.body
    step as ⟨n, hn⟩
    by_cases hlt : idx < n
    · simp only [hlt, ↓reduceIte]
      have hidx : idx.val < id.val.length := by simp [Slice.length] at *; scalar_tac
      step as ⟨b, _, hb⟩
      have hget : id.val[idx.val]'hidx = b := hb.symm
      apply WP.spec_bind (is_member_id_byte_iff b)
      intro okb hokb
      cases okb with
      | true =>
        simp only [↓reduceIte]
        step as ⟨next, hnext⟩
        refine ⟨by scalar_tac, fun j hj x hx => ?_, by scalar_tac⟩
        by_cases eq : j = idx.val
        · subst j; rw [List.getElem?_eq_getElem hidx, hget] at hx; cases hx; exact hokb.mp rfl
        · exact hsoFar j (by scalar_tac) x hx
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
        constructor
        · intro h; cases h
        · intro all; exact False.elim (Bool.false_ne_true (hokb.mpr (all b (hget ▸ List.getElem_mem hidx))))
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have heq : idx.val = id.val.length := by simp [Slice.length] at *; scalar_tac
      constructor
      · intro _ b hb
        obtain ⟨j, hj, rfl⟩ := List.mem_iff_getElem.mp hb
        exact hsoFar j (by omega) _ (List.getElem?_eq_getElem hj)
      · intro _; trivial
  · exact ⟨hi, hprev⟩

-- Exact iff soundness of extracted `protocol::is_valid_member_id_bytes`.
theorem is_valid_member_id_bytes_iff (id : Slice Std.U8) :
    protocol.is_valid_member_id_bytes id ⦃ r =>
      r = true ↔ (0 < id.length ∧ id.length ≤ 64 ∧ ∀ b ∈ id.val, IsMemberIdByte b) ⦄ := by
  unfold protocol.is_valid_member_id_bytes core.slice.Slice.is_empty
  step as ⟨n, hn⟩
  by_cases he : n = 0#usize
  · simp only [he, decide_true, ↓reduceIte, WP.spec_ok]
    have hz : id.length = 0 := by
      have : n.val = 0 := by rw [he]; rfl
      scalar_tac
    simp [hz]
  · simp only [he, decide_false, Bool.false_eq_true, ↓reduceIte]
    have hpos : 0 < id.length := by
      have hne0 : n.val ≠ 0 := by
        intro hz; apply he; cases n; congr; apply BitVec.eq_of_toNat_eq; exact hz
      scalar_tac
    step as ⟨n2, hn2⟩
    by_cases hgt : n2 > protocol.MAX_MEMBER_ID_BYTES
    · simp only [hgt, ↓reduceIte, WP.spec_ok]
      have hmax : protocol.MAX_MEMBER_ID_BYTES.val = 64 := by simp [protocol.MAX_MEMBER_ID_BYTES]
      have hng : ¬(id.length ≤ 64) := by scalar_tac
      simp [hng]
    · simp only [hgt, ↓reduceIte]
      have hmax : protocol.MAX_MEMBER_ID_BYTES.val = 64 := by simp [protocol.MAX_MEMBER_ID_BYTES]
      have hle64 : id.length ≤ 64 := by scalar_tac
      apply WP.spec_mono (is_valid_member_id_bytes_loop_spec id 0#usize (by scalar_tac)
        (fun _ hj => by have : (0#usize : Std.Usize).val = 0 := rfl; omega))
      intro r hr
      simp [hpos, hle64, hr]

private theorem is_valid_member_name_bytes_loop_spec (s : Slice Std.U8) (i : Std.Usize) (hns : Bool)
    (hlen_le : s.length ≤ 128) (hi : i.val ≤ s.length)
    (hinv :
      (hns = true ↔ ∃ j, ∃ (hj : j < s.val.length), j < i.val ∧ (s.val[j]'hj).val ≠ 0x20) ∧
      (∀ j, (hj : j < s.val.length) → j < i.val →
        0x20 ≤ (s.val[j]'hj).val ∧ (s.val[j]'hj).val ≠ 0x7f) ∧
      (∀ j, (h1 : j + 1 < s.val.length) → j < i.val →
        ¬IsBadNamePair (s.val[j]'(by omega)) (s.val[j + 1]'h1)) ∧
      (∀ j, (h2 : j + 2 < s.val.length) → j < i.val →
        ¬IsBadNameTriple (s.val[j]'(by omega)) (s.val[j + 1]'(by omega)) (s.val[j + 2]'h2))) :
    protocol.is_valid_member_name_bytes_loop s i hns ⦃ r =>
      r = true ↔ SafeNameBytes s.val ⦄ := by
  have hslen : s.val.length = s.length := rfl
  unfold protocol.is_valid_member_name_bytes_loop
  apply loop.spec_decr_nat
    (measure := fun st => s.length - st.1.val)
    (inv := fun st =>
      st.1.val ≤ s.length ∧
      (st.2 = true ↔ ∃ j, ∃ (hj : j < s.val.length), j < st.1.val ∧ (s.val[j]'hj).val ≠ 0x20) ∧
      (∀ j, (hj : j < s.val.length) → j < st.1.val →
        0x20 ≤ (s.val[j]'hj).val ∧ (s.val[j]'hj).val ≠ 0x7f) ∧
      (∀ j, (h1 : j + 1 < s.val.length) → j < st.1.val →
        ¬IsBadNamePair (s.val[j]'(by omega)) (s.val[j + 1]'h1)) ∧
      (∀ j, (h2 : j + 2 < s.val.length) → j < st.1.val →
        ¬IsBadNameTriple (s.val[j]'(by omega)) (s.val[j + 1]'(by omega)) (s.val[j + 2]'h2)))
  · rintro ⟨idx, cur_hns⟩ ⟨hle, h_hns, h_ctrl, h_pair, h_tri⟩
    dsimp only at hle h_hns h_ctrl h_pair h_tri
    unfold protocol.is_valid_member_name_bytes_loop.body
    step as ⟨n, hn⟩
    by_cases hlt : idx < n
    · simp only [hlt, ↓reduceIte]
      have hidx_lt_n : idx.val < n.val := hlt
      have hidx : idx.val < s.val.length := by omega
      step as ⟨b, _, hb⟩
      have hget : s.val[idx.val]'hidx = b := hb.symm
      by_cases hlt32 : b < 32#u8
      · simp only [hlt32, ↓reduceIte, WP.spec_ok]
        have hb32 : b.val < 0x20 := by scalar_tac
        constructor
        · intro h; cases h
        · rintro ⟨_, hsafe, _, _⟩
          have := (hsafe b (hget ▸ List.getElem_mem hidx)).1; omega
      · simp only [hlt32, ↓reduceIte]
        have hb_ge32 : 0x20 ≤ b.val := by scalar_tac
        by_cases hdel : b = 127#u8
        · simp only [hdel, ↓reduceIte, WP.spec_ok]
          have hb7f : b.val = 0x7f := by rw [hdel]; rfl
          constructor
          · intro h; cases h
          · rintro ⟨_, hsafe, _, _⟩
            exact False.elim ((hsafe b (hget ▸ List.getElem_mem hidx)).2 hb7f)
        · simp only [hdel, ↓reduceIte]
          have hb_ne7f : b.val ≠ 0x7f := by
            intro h; apply hdel; apply UScalar.eq_of_val_eq; exact h
          have hstep_hns :
              (if b != 32#u8 then ok true else ok cur_hns) ⦃ hns1 =>
                hns1 = true ↔ ∃ j, ∃ (hj : j < s.val.length), j < idx.val + 1 ∧ (s.val[j]'hj).val ≠ 0x20 ⦄ := by
            by_cases hne32 : (b != 32#u8) = true
            · simp only [hne32, ↓reduceIte, WP.spec_ok]
              have hb_ne20 : b.val ≠ 0x20 := by simp only [bne_iff_ne] at hne32; intro h; apply hne32; apply UScalar.eq_of_val_eq; exact h
              exact ⟨fun _ => ⟨idx.val, hidx, by omega, by rw [hget]; exact hb_ne20⟩, fun _ => trivial⟩
            · simp only [hne32, Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
              have hb_eq20 : b.val = 0x20 := by simpa [bne_iff_ne] using hne32
              constructor
              · intro ht
                obtain ⟨j, hj, hji, hne⟩ := h_hns.mp ht
                exact ⟨j, hj, by omega, hne⟩
              · rintro ⟨j, hj, hji, hne⟩
                apply h_hns.mpr
                by_cases heq : j = idx.val
                · subst heq; rw [hget] at hne; exact absurd hb_eq20 hne
                · exact ⟨j, hj, by omega, hne⟩
          apply WP.spec_bind hstep_hns
          intro hns1 hhns1
          step as ⟨idx1, hidx1⟩
          have hcont_ok :
              (∀ (h1 : idx.val + 1 < s.val.length), ¬IsBadNamePair (s.val[idx.val]'hidx) (s.val[idx.val + 1]'h1)) →
              (∀ (h2 : idx.val + 2 < s.val.length), ¬IsBadNameTriple (s.val[idx.val]'hidx) (s.val[idx.val + 1]'(by omega)) (s.val[idx.val + 2]'h2)) →
              idx1.val ≤ s.length ∧
              (hns1 = true ↔ ∃ j, ∃ (hj : j < s.val.length), j < idx1.val ∧ (s.val[j]'hj).val ≠ 0x20) ∧
              (∀ j, (hj : j < s.val.length) → j < idx1.val → 0x20 ≤ (s.val[j]'hj).val ∧ (s.val[j]'hj).val ≠ 0x7f) ∧
              (∀ j, (h1 : j + 1 < s.val.length) → j < idx1.val → ¬IsBadNamePair (s.val[j]'(by omega)) (s.val[j + 1]'h1)) ∧
              (∀ j, (h2 : j + 2 < s.val.length) → j < idx1.val → ¬IsBadNameTriple (s.val[j]'(by omega)) (s.val[j + 1]'(by omega)) (s.val[j + 2]'h2)) ∧
              s.length - idx1.val < s.length - idx.val := by
            intro hp_cur ht_cur
            refine ⟨by omega, ?_, ?_, ?_, ?_, by omega⟩
            · simpa [hidx1] using hhns1
            · intro j hj hji
              by_cases eq : j = idx.val
              · subst eq; rw [hget]; exact ⟨hb_ge32, hb_ne7f⟩
              · exact h_ctrl j hj (by omega)
            · intro j h1 hji
              by_cases eq : j = idx.val
              · subst eq; exact hp_cur h1
              · exact h_pair j h1 (by omega)
            · intro j h2 hji
              by_cases eq : j = idx.val
              · subst eq; exact ht_cur h2
              · exact h_tri j h2 (by omega)
          by_cases h1lt : idx1 < n
          · simp only [h1lt, ↓reduceIte]
            have h1_lt_n : idx1.val < n.val := h1lt
            have h1_lt : idx.val + 1 < s.val.length := by omega
            step as ⟨b1, _, hb1⟩
            have hget1 : s.val[idx.val + 1]'h1_lt = b1 := by rw [hb1]; congr 1; omega
            apply WP.spec_bind (is_bad_name_pair_iff b b1)
            intro bp hbp
            cases bp with
            | true =>
              simp only [↓reduceIte, WP.spec_ok]
              constructor
              · intro h; cases h
              · rintro ⟨_, _, hp_all, _⟩
                exact False.elim (hp_all idx.val h1_lt (by rw [hget, hget1]; exact hbp.mp rfl))
            | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              have hp_cur : ∀ (h1 : idx.val + 1 < s.val.length), ¬IsBadNamePair (s.val[idx.val]'hidx) (s.val[idx.val + 1]'h1) := by
                intro _; rw [hget, hget1]; intro hbad; exact Bool.false_ne_true (hbp.mpr hbad)
              step as ⟨idx2, hidx2⟩
              by_cases h2lt : idx2 < n
              · simp only [h2lt, ↓reduceIte]
                have h2_lt_n : idx2.val < n.val := h2lt
                have h2_lt : idx.val + 2 < s.val.length := by omega
                step as ⟨b1', _, hb1'⟩
                step as ⟨b2, _, hb2⟩
                have hget1' : s.val[idx.val + 1]'(by omega) = b1' := by rw [hb1']; congr 1; omega
                have hget2 : s.val[idx.val + 2]'h2_lt = b2 := by rw [hb2]; congr 1; omega
                apply WP.spec_bind (is_bad_name_triple_iff b b1' b2)
                intro bt hbt
                cases bt with
                | true =>
                  simp only [↓reduceIte, WP.spec_ok]
                  constructor
                  · intro h; cases h
                  · rintro ⟨_, _, _, ht_all⟩
                    exact False.elim (ht_all idx.val h2_lt (by rw [hget, hget1', hget2]; exact hbt.mp rfl))
                | false =>
                  simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
                  have ht_cur : ∀ (h2 : idx.val + 2 < s.val.length), ¬IsBadNameTriple (s.val[idx.val]'hidx) (s.val[idx.val + 1]'(by omega)) (s.val[idx.val + 2]'h2) := by
                    intro _; rw [hget, hget1', hget2]; intro hbad; exact Bool.false_ne_true (hbt.mpr hbad)
                  exact hcont_ok hp_cur ht_cur
              · simp only [h2lt, ↓reduceIte, WP.spec_ok]
                have h2_ge : ¬(idx.val + 2 < s.val.length) := by
                  intro hlt2; apply h2lt; change idx2.val < n.val; omega
                exact hcont_ok hp_cur (fun h2 => absurd h2 h2_ge)
          · simp only [h1lt, ↓reduceIte]
            have h1_ge : ¬(idx.val + 1 < s.val.length) := by
              intro hlt1; apply h1lt; change idx1.val < n.val; omega
            step as ⟨idx2, hidx2⟩
            have h2_ge_u : ¬(idx2 < n) := by
              intro hlt2; have : idx2.val < n.val := hlt2; exact h1_ge (by omega)
            simp only [h2_ge_u, ↓reduceIte, WP.spec_ok]
            exact hcont_ok (fun h1 => absurd h1 h1_ge) (fun h2 => absurd (by omega) h1_ge)
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have heq : idx.val = s.val.length := by
        by_contra hne; apply hlt; change idx.val < n.val; omega
      constructor
      · intro ht
        obtain ⟨j, hj, _, hne⟩ := h_hns.mp ht
        refine ⟨⟨s.val[j]'hj, List.getElem_mem hj, hne⟩, ?_, ?_, ?_⟩
        · intro b hb; obtain ⟨k, hk, rfl⟩ := List.mem_iff_getElem.mp hb; exact h_ctrl k hk (by omega)
        · intro j h1; exact h_pair j h1 (by omega)
        · intro j h2; exact h_tri j h2 (by omega)
      · rintro ⟨⟨b, hb, hne⟩, _, _, _⟩
        obtain ⟨j, hj, rfl⟩ := List.mem_iff_getElem.mp hb
        exact h_hns.mpr ⟨j, hj, by omega, hne⟩
  · exact ⟨hi, hinv⟩

-- Exact iff soundness of extracted `protocol::is_valid_member_name_bytes`.
theorem is_valid_member_name_bytes_iff (s : Slice Std.U8) :
    protocol.is_valid_member_name_bytes s ⦃ r =>
      r = true ↔ (0 < s.length ∧ s.length ≤ 128 ∧ SafeNameBytes s.val) ⦄ := by
  unfold protocol.is_valid_member_name_bytes core.slice.Slice.is_empty
  step as ⟨n, hn⟩
  by_cases he : n = 0#usize
  · simp only [he, decide_true, ↓reduceIte, WP.spec_ok]
    have hz : s.length = 0 := by rw [← hn, he]; rfl
    simp [hz]
  · simp only [he, decide_false, Bool.false_eq_true, ↓reduceIte]
    have hpos : 0 < s.length := by
      have hne0 : n.val ≠ 0 := by intro hz; apply he; cases n; congr; apply BitVec.eq_of_toNat_eq; exact hz
      scalar_tac
    step as ⟨n2, hn2⟩
    by_cases hgt : n2 > protocol.MAX_MEMBER_NAME_BYTES
    · simp only [hgt, ↓reduceIte, WP.spec_ok]
      have hmax : protocol.MAX_MEMBER_NAME_BYTES.val = 128 := by simp [protocol.MAX_MEMBER_NAME_BYTES]
      have hng : ¬(s.length ≤ 128) := by scalar_tac
      simp [hng]
    · simp only [hgt, ↓reduceIte]
      have hmax : protocol.MAX_MEMBER_NAME_BYTES.val = 128 := by simp [protocol.MAX_MEMBER_NAME_BYTES]
      have hle128 : s.length ≤ 128 := by scalar_tac
      apply WP.spec_mono (is_valid_member_name_bytes_loop_spec s 0#usize false hle128 (by scalar_tac)
        ⟨by simp, fun _ _ hj => by have : (0#usize : Std.Usize).val = 0 := rfl; omega,
         fun _ _ hj => by have : (0#usize : Std.Usize).val = 0 := rfl; omega,
         fun _ _ hj => by have : (0#usize : Std.Usize).val = 0 := rfl; omega⟩)
      intro r hr
      simp [hpos, hle128, hr]

-- Direct corollary: any accepted display name is bounded and free of ESC, CR, LF, NUL, DEL, 8-bit CSI, and Bidi RLO.
theorem valid_member_name_no_terminal_spoof (s : Slice Std.U8) :
    protocol.is_valid_member_name_bytes s ⦃ r =>
      r = true →
        s.length ≤ 128 ∧
        (∀ b ∈ s.val, b.val ≠ 0x1b ∧ b.val ≠ 0x0d ∧ b.val ≠ 0x0a ∧ b.val ≠ 0x00 ∧ b.val ≠ 0x7f) ∧
        (∀ j, (h1 : j + 1 < s.val.length) →
          ¬((s.val[j]'(by omega)).val = 0xc2 ∧ (s.val[j + 1]'h1).val = 0x9b)) ∧
        (∀ j, (h2 : j + 2 < s.val.length) →
          ¬((s.val[j]'(by omega)).val = 0xe2 ∧ (s.val[j + 1]'(by omega)).val = 0x80 ∧ (s.val[j + 2]'h2).val = 0xae)) ⦄ := by
  apply WP.spec_mono (is_valid_member_name_bytes_iff s)
  intro r hr ht
  obtain ⟨_, hle, _, hctrl, hpair, htri⟩ := hr.mp ht
  refine ⟨hle, fun b hb => ?_, fun j h1 hcsi => ?_, fun j h2 hrlo => ?_⟩
  · obtain ⟨hge, hne7f⟩ := hctrl b hb; omega
  · exact hpair j h1 (Or.inl ⟨hcsi.1, by omega, by omega⟩)
  · exact htri j h2 ⟨hrlo.1, Or.inl ⟨hrlo.2.1, Or.inr (Or.inr ⟨by omega, by omega⟩)⟩⟩

def SanitizedTerminalBytes (xs : List Std.U8) : Prop :=
  (∀ b ∈ xs, 0x20 ≤ b.val ∧ b.val ≠ 0x7f) ∧
  (∀ j, (h1 : j + 1 < xs.length) → ¬IsBadNamePair (xs[j]'(by omega)) (xs[j + 1]'h1)) ∧
  (∀ j, (h2 : j + 2 < xs.length) → ¬IsBadNameTriple (xs[j]'(by omega)) (xs[j + 1]'(by omega)) (xs[j + 2]'h2))

private def SanitizeTailInv (inp : List Std.U8) (out : List Std.U8) (idx : Nat) : Prop :=
  (∀ (h1 : 0 < out.length),
    (out[out.length - 1]'(by omega)).val < 0x80 ∨
    (0 < idx ∧
      ∃ (hp : idx - 1 < inp.length),
        out[out.length - 1]'(by omega) = inp[idx - 1]'hp ∧
        (∀ (hn : idx < inp.length), ¬IsBadNamePair (inp[idx - 1]'hp) (inp[idx]'hn)) ∧
        (∀ (hn2 : idx + 1 < inp.length), ¬IsBadNameTriple (inp[idx - 1]'hp) (inp[idx]'(by omega)) (inp[idx + 1]'hn2)))) ∧
  (∀ (h2 : 1 < out.length),
    (out[out.length - 2]'(by omega)).val < 0x80 ∨
    (out[out.length - 1]'(by omega)).val < 0x80 ∨
    (1 < idx ∧
      ∃ (hp2 : idx - 2 < inp.length) (hp1 : idx - 1 < inp.length),
        out[out.length - 2]'(by omega) = inp[idx - 2]'hp2 ∧
        out[out.length - 1]'(by omega) = inp[idx - 1]'hp1 ∧
        (∀ (hn : idx < inp.length), ¬IsBadNameTriple (inp[idx - 2]'hp2) (inp[idx - 1]'hp1) (inp[idx]'hn))))

private theorem sanitize_push_ascii_preserves
    (inp out : List Std.U8) (idx' : Nat) (c : Std.U8)
    (hc_lo : 0x20 ≤ c.val) (hc_hi : c.val < 0x7f)
    (hsan : SanitizedTerminalBytes out) :
    SanitizedTerminalBytes (out ++ [c]) ∧ SanitizeTailInv inp (out ++ [c]) idx' := by
  obtain ⟨hctrl, hpair, htri⟩ := hsan
  have hlen : (out ++ [c]).length = out.length + 1 := by simp
  refine ⟨⟨?_, ?_, ?_⟩, ⟨?_, ?_⟩⟩
  · intro x hx
    rcases List.mem_append.mp hx with ho | hs
    · exact hctrl x ho
    · simp only [List.mem_singleton] at hs; subst hs; omega
  · intro j h1
    by_cases hlt : j + 1 < out.length
    · rw [List.getElem_append_left (by omega), List.getElem_append_left hlt]
      exact hpair j hlt
    · have hj : j = out.length - 1 := by omega
      have hj1 : j + 1 = out.length := by omega
      have hlast : (out ++ [c])[j + 1]'h1 = c := by simp [hj1]
      rw [hlast]; unfold IsBadNamePair; omega
  · intro j h2
    by_cases hlt : j + 2 < out.length
    · rw [List.getElem_append_left (by omega), List.getElem_append_left (by omega), List.getElem_append_left hlt]
      exact htri j hlt
    · have hj2 : j + 2 = out.length := by omega
      have hlast : (out ++ [c])[j + 2]'h2 = c := by simp [hj2]
      rw [hlast]; unfold IsBadNameTriple; omega
  · intro _
    left
    have hlast : (out ++ [c])[(out ++ [c]).length - 1]'(by omega) = c := by simp
    rw [hlast]; omega
  · intro _
    right; left
    have hlast : (out ++ [c])[(out ++ [c]).length - 1]'(by omega) = c := by simp
    rw [hlast]; omega

private theorem sanitize_push_copy_preserves
    (inp out : List Std.U8) (idx : Nat) (hidx : idx < inp.length)
    (hb_ge : 0x20 ≤ (inp[idx]'hidx).val) (hb_ne : (inp[idx]'hidx).val ≠ 0x7f)
    (hnp : ∀ (h1 : idx + 1 < inp.length), ¬IsBadNamePair (inp[idx]'hidx) (inp[idx + 1]'h1))
    (hnt : ∀ (h2 : idx + 2 < inp.length), ¬IsBadNameTriple (inp[idx]'hidx) (inp[idx + 1]'(by omega)) (inp[idx + 2]'h2))
    (hsan : SanitizedTerminalBytes out) (htail : SanitizeTailInv inp out idx) :
    SanitizedTerminalBytes (out ++ [inp[idx]'hidx]) ∧ SanitizeTailInv inp (out ++ [inp[idx]'hidx]) (idx + 1) := by
  set b := inp[idx]'hidx
  obtain ⟨hctrl, hpair, htri⟩ := hsan
  obtain ⟨ht1, ht2⟩ := htail
  have hlen : (out ++ [b]).length = out.length + 1 := by simp
  refine ⟨⟨?_, ?_, ?_⟩, ⟨?_, ?_⟩⟩
  · intro x hx
    rcases List.mem_append.mp hx with ho | hs
    · exact hctrl x ho
    · simp only [List.mem_singleton] at hs; subst hs; exact ⟨hb_ge, hb_ne⟩
  · intro j h1
    by_cases hlt : j + 1 < out.length
    · rw [List.getElem_append_left (by omega), List.getElem_append_left hlt]
      exact hpair j hlt
    · have hj : j = out.length - 1 := by omega
      have hpos : 0 < out.length := by omega
      have h0 : (out ++ [b])[j]'(by omega) = out[out.length - 1]'(by omega) := by
        rw [List.getElem_append_left (by omega)]; congr 1
      have h1e : (out ++ [b])[j + 1]'h1 = b := by
        have : j + 1 = out.length := by omega
        simp [this]
      rw [h0, h1e]
      rcases ht1 hpos with hlt80 | ⟨_, hp, heq, hnp_prev, _⟩
      · unfold IsBadNamePair; omega
      · rw [heq]; exact hnp_prev hidx
  · intro j h2
    by_cases hlt : j + 2 < out.length
    · rw [List.getElem_append_left (by omega), List.getElem_append_left (by omega), List.getElem_append_left hlt]
      exact htri j hlt
    · have hj : j = out.length - 2 := by omega
      have h1gt : 1 < out.length := by omega
      have h0 : (out ++ [b])[j]'(by omega) = out[out.length - 2]'(by omega) := by
        rw [List.getElem_append_left (by omega)]; congr 1
      have h1e : (out ++ [b])[j + 1]'(by omega) = out[out.length - 1]'(by omega) := by
        rw [List.getElem_append_left (by omega)]; congr 1; omega
      have h2e : (out ++ [b])[j + 2]'h2 = b := by
        have : j + 2 = out.length := by omega
        simp [this]
      rw [h0, h1e, h2e]
      rcases ht2 h1gt with hlt80 | hlt80 | ⟨_, hp2, hp1, heq2, heq1, hnt_prev⟩
      · unfold IsBadNameTriple; omega
      · unfold IsBadNameTriple; omega
      · rw [heq2, heq1]; exact hnt_prev hidx
  · intro _
    right
    refine ⟨by omega, by omega, ?_, ?_, ?_⟩
    · have hlast : (out ++ [b])[(out ++ [b]).length - 1]'(by omega) = b := by simp
      rw [hlast]; change inp[idx]'hidx = inp[idx + 1 - 1]'(by omega); congr 1
    · intro hn; exact hnp hn
    · intro hn2; exact hnt hn2
  · intro h2
    have hpos : 0 < out.length := by omega
    have hprev_elem : (out ++ [b])[(out ++ [b]).length - 2]'(by omega) = out[out.length - 1]'(by omega) := by
      have : (out ++ [b]).length - 2 = out.length - 1 := by omega
      simp only [this]; rw [List.getElem_append_left (by omega)]
    have hlast_elem : (out ++ [b])[(out ++ [b]).length - 1]'(by omega) = b := by simp
    rcases ht1 hpos with hlt80 | ⟨hidx_pos, hp, heq, _, hnt_prev⟩
    · left; rw [hprev_elem]; exact hlt80
    · right; right
      have hp2 : idx + 1 - 2 < inp.length := by omega
      have hp1 : idx + 1 - 1 < inp.length := by omega
      refine ⟨by omega, hp2, hp1, ?_, ?_, ?_⟩
      · rw [hprev_elem, heq]; congr 1
      · rw [hlast_elem]; change inp[idx]'hidx = inp[idx + 1 - 1]'hp1; congr 1
      · intro hn; exact hnt_prev hn

private theorem sanitize_terminal_line_loop_spec
    (input : Slice Std.U8) (out : alloc.vec.Vec Std.U8) (i : Std.Usize)
    (hcap : input.length + 3 ≤ Std.Usize.max)
    (hi : i.val ≤ input.length) (hout_le : out.length ≤ i.val)
    (hsan : SanitizedTerminalBytes out.val) (htail : SanitizeTailInv input.val out.val i.val) :
    protocol.sanitize_terminal_line_loop input out i ⦃ r =>
      r.length ≤ input.length ∧ SanitizedTerminalBytes r.val ⦄ := by
  have hslen : input.val.length = input.length := rfl
  unfold protocol.sanitize_terminal_line_loop
  apply loop.spec_decr_nat
    (measure := fun st => input.length - st.2.val)
    (inv := fun st =>
      st.2.val ≤ input.length ∧ st.1.length ≤ st.2.val ∧
      SanitizedTerminalBytes st.1.val ∧ SanitizeTailInv input.val st.1.val st.2.val)
  · rintro ⟨cur_out, idx⟩ ⟨hle, hout_cur, hsan_cur, htail_cur⟩
    dsimp only at hle hout_cur hsan_cur htail_cur
    unfold protocol.sanitize_terminal_line_loop.body
    step as ⟨n, hn⟩
    by_cases hlt : idx < n
    · simp only [hlt, ↓reduceIte]
      have hidx_lt_n : idx.val < n.val := hlt
      have hidx : idx.val < input.val.length := by omega
      have hpush_ok : cur_out.length + 1 ≤ Std.Usize.max := by omega
      step as ⟨b, _, hb⟩
      have hget : input.val[idx.val]'hidx = b := hb.symm
      by_cases htab : b = 9#u8
      · simp only [htab, ↓reduceIte]
        step as ⟨out1, hout1_len, hout1_val⟩
        step as ⟨idx1, hidx1⟩
        have ⟨hs', ht'⟩ := sanitize_push_ascii_preserves input.val cur_out.val idx1.val 32#u8 (by decide) (by decide) hsan_cur
        exact ⟨by omega, by omega, by rw [hout1_val]; exact hs', by rw [hout1_val]; exact ht', by omega⟩
      · simp only [htab, ↓reduceIte]
        by_cases hlt32 : b < 32#u8
        · simp only [hlt32, ↓reduceIte]
          step as ⟨out1, hout1_len, hout1_val⟩
          step as ⟨idx1, hidx1⟩
          have ⟨hs', ht'⟩ := sanitize_push_ascii_preserves input.val cur_out.val idx1.val 63#u8 (by decide) (by decide) hsan_cur
          exact ⟨by omega, by omega, by rw [hout1_val]; exact hs', by rw [hout1_val]; exact ht', by omega⟩
        · simp only [hlt32, ↓reduceIte]
          have hb_ge32 : 0x20 ≤ b.val := by scalar_tac
          by_cases hdel : b = 127#u8
          · simp only [hdel, ↓reduceIte]
            step as ⟨out1, hout1_len, hout1_val⟩
            step as ⟨idx1, hidx1⟩
            have ⟨hs', ht'⟩ := sanitize_push_ascii_preserves input.val cur_out.val idx1.val 63#u8 (by decide) (by decide) hsan_cur
            exact ⟨by omega, by omega, by rw [hout1_val]; exact hs', by rw [hout1_val]; exact ht', by omega⟩
          · simp only [hdel, ↓reduceIte]
            have hb_ne7f : b.val ≠ 0x7f := by intro h; apply hdel; apply UScalar.eq_of_val_eq; exact h
            step as ⟨idx1, hidx1⟩
            by_cases h1lt : idx1 < n
            · simp only [h1lt, ↓reduceIte]
              have h1_lt_n : idx1.val < n.val := h1lt
              have h1_lt : idx.val + 1 < input.val.length := by omega
              step as ⟨b1, _, hb1⟩
              have hget1 : input.val[idx.val + 1]'h1_lt = b1 := by rw [hb1]; congr 1; omega
              apply WP.spec_bind (is_bad_name_pair_iff b b1)
              intro bp hbp
              cases bp with
              | true =>
                simp only [↓reduceIte]
                step as ⟨out1, hout1_len, hout1_val⟩
                step as ⟨idx2, hidx2⟩
                have ⟨hs', ht'⟩ := sanitize_push_ascii_preserves input.val cur_out.val idx2.val 63#u8 (by decide) (by decide) hsan_cur
                exact ⟨by omega, by omega, by rw [hout1_val]; exact hs', by rw [hout1_val]; exact ht', by omega⟩
              | false =>
                simp only [Bool.false_eq_true, ↓reduceIte]
                have hnp : ∀ (h1 : idx.val + 1 < input.val.length), ¬IsBadNamePair (input.val[idx.val]'hidx) (input.val[idx.val + 1]'h1) := by
                  intro _; rw [hget, hget1]; intro hbad; exact Bool.false_ne_true (hbp.mpr hbad)
                step as ⟨idx2, hidx2⟩
                by_cases h2lt : idx2 < n
                · simp only [h2lt, ↓reduceIte]
                  have h2_lt_n : idx2.val < n.val := h2lt
                  have h2_lt : idx.val + 2 < input.val.length := by omega
                  step as ⟨b1', _, hb1'⟩
                  step as ⟨b2, _, hb2⟩
                  have hget1' : input.val[idx.val + 1]'(by omega) = b1' := by rw [hb1']; congr 1; omega
                  have hget2 : input.val[idx.val + 2]'h2_lt = b2 := by rw [hb2]; congr 1; omega
                  apply WP.spec_bind (is_bad_name_triple_iff b b1' b2)
                  intro bt hbt
                  cases bt with
                  | true =>
                    simp only [↓reduceIte]
                    step as ⟨out1, hout1_len, hout1_val⟩
                    step as ⟨idx3, hidx3⟩
                    have ⟨hs', ht'⟩ := sanitize_push_ascii_preserves input.val cur_out.val idx3.val 63#u8 (by decide) (by decide) hsan_cur
                    exact ⟨by omega, by omega, by rw [hout1_val]; exact hs', by rw [hout1_val]; exact ht', by omega⟩
                  | false =>
                    simp only [Bool.false_eq_true, ↓reduceIte]
                    have hnt : ∀ (h2 : idx.val + 2 < input.val.length), ¬IsBadNameTriple (input.val[idx.val]'hidx) (input.val[idx.val + 1]'(by omega)) (input.val[idx.val + 2]'h2) := by
                      intro _; rw [hget, hget1', hget2]; intro hbad; exact Bool.false_ne_true (hbt.mpr hbad)
                    step as ⟨out1, hout1_len, hout1_val⟩
                    have ⟨hs', ht'⟩ := sanitize_push_copy_preserves input.val cur_out.val idx.val hidx (by rw [hget]; exact hb_ge32) (by rw [hget]; exact hb_ne7f) hnp hnt hsan_cur htail_cur
                    exact ⟨by omega, by omega, by rw [hout1_val, ← hget]; exact hs', by rw [hout1_val, ← hget, hidx1]; exact ht', by omega⟩
                · simp only [h2lt, ↓reduceIte]
                  have h2_ge : ¬(idx.val + 2 < input.val.length) := by intro h; apply h2lt; change idx2.val < n.val; omega
                  step as ⟨out1, hout1_len, hout1_val⟩
                  have ⟨hs', ht'⟩ := sanitize_push_copy_preserves input.val cur_out.val idx.val hidx (by rw [hget]; exact hb_ge32) (by rw [hget]; exact hb_ne7f) hnp (fun h2 => absurd h2 h2_ge) hsan_cur htail_cur
                  exact ⟨by omega, by omega, by rw [hout1_val, ← hget]; exact hs', by rw [hout1_val, ← hget, hidx1]; exact ht', by omega⟩
            · simp only [h1lt, ↓reduceIte]
              have h1_ge : ¬(idx.val + 1 < input.val.length) := by intro h; apply h1lt; change idx1.val < n.val; omega
              step as ⟨idx2, hidx2⟩
              have h2_ge_u : ¬(idx2 < n) := by intro h; have : idx2.val < n.val := h; exact h1_ge (by omega)
              simp only [h2_ge_u, ↓reduceIte]
              step as ⟨out1, hout1_len, hout1_val⟩
              have ⟨hs', ht'⟩ := sanitize_push_copy_preserves input.val cur_out.val idx.val hidx (by rw [hget]; exact hb_ge32) (by rw [hget]; exact hb_ne7f) (fun h1 => absurd h1 h1_ge) (fun h2 => absurd (by omega) h1_ge) hsan_cur htail_cur
              exact ⟨by omega, by omega, by rw [hout1_val, ← hget]; exact hs', by rw [hout1_val, ← hget, hidx1]; exact ht', by omega⟩
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      exact ⟨by omega, hsan_cur⟩
  · exact ⟨hi, hout_le, hsan, htail⟩

-- Soundness of extracted `protocol::sanitize_terminal_line`: never amplifies length and strips every
-- ASCII C0/DEL byte, UTF-8 C1 control (incl. 8-bit CSI), and Unicode Bidi/line-separator sequence.
theorem sanitize_terminal_line_sound (input : Slice Std.U8) (hcap : input.length + 3 ≤ Std.Usize.max) :
    protocol.sanitize_terminal_line input ⦃ r =>
      r.length ≤ input.length ∧ SanitizedTerminalBytes r.val ⦄ := by
  have hnew : alloc.vec.Vec.new Std.U8 ⦃ v => v.val = [] ∧ v.length = 0 ⦄ := by
    unfold alloc.vec.Vec.new rust_primitives.sequence.seq_empty
    have h1 : (ok (Slice.new Std.U8) : RustM (rust_primitives.sequence.Seq Std.U8)) ⦃ s => s = Slice.new Std.U8 ⦄ :=
      (WP.spec_ok _).mpr rfl
    apply WP.spec_bind h1; intro s hs; subst hs; exact (WP.spec_ok _).mpr ⟨rfl, rfl⟩
  unfold protocol.sanitize_terminal_line
  apply WP.spec_bind hnew
  rintro out0 ⟨he, hl⟩
  have hsan0 : SanitizedTerminalBytes out0.val := by
    rw [he]; refine ⟨by simp, fun _ h => by simp at h, fun _ h => by simp at h⟩
  have htail0 : SanitizeTailInv input.val out0.val 0 := by
    rw [he]; exact ⟨fun h => by simp at h, fun h => by simp at h⟩
  exact sanitize_terminal_line_loop_spec input out0 0#usize hcap (by scalar_tac) (by omega) hsan0 htail0

end Primitives
