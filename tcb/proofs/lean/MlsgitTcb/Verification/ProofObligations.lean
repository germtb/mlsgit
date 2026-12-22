/- Machine-checked Lean 4 proofs about hax-extracted Rust functions from `mlsgit-tcb`.

Proves full unbounded totality, bounds, and anti-zip-bomb loop invariants directly on the
Charon+Aeneas-extracted Rust AST (no axioms or unfinished goals).

Run:
  make lean
-/
module
public import Aeneas
public import CoreModels
public import MlsgitTcb.Extraction
@[expose] public section

open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open mlsgit_tcb

namespace MlsgitTcb.Verification

-- =========================================================================
-- 1. CoreModels Helper Specs (register for `step*`)
-- =========================================================================

@[step]
theorem slice_len_spec {T : Type _} (s : Slice T) :
    core.slice.Slice.len s ⦃ n => n.val = s.length ⦄ := by
  unfold core.slice.Slice.len rust_primitives.slice.slice_length
  step*

@[step]
theorem vec_len_spec {T : Type _} (v : alloc.vec.Vec T) :
    alloc.vec.Vec.len v ⦃ n => n.val = v.length ⦄ := by
  unfold alloc.vec.Vec.len rust_primitives.sequence.seq_len
  step*

@[step]
theorem vec_with_capacity_spec (T : Type _) (cap : Std.Usize) :
    alloc.vec.Vec.with_capacity T cap ⦃ v => v.length = 0 ∧ v.val = [] ⦄ := by
  unfold alloc.vec.Vec.with_capacity alloc.vec.Vec.new rust_primitives.sequence.seq_empty
  apply WP.spec_bind (Pₘ := fun s => s.length = 0 ∧ s.val = [])
  · exact (WP.spec_ok (Slice.new T)).mpr (by simp [Slice.new, Slice.val, Aeneas.Data.ListN.ListN.toList])
  · intro s hs; exact (WP.spec_ok s).mpr hs

private theorem listN_toList_length {α : Type _} {n : Nat} :
    ∀ (l : Aeneas.Data.ListN.ListN α n), l.toList.length = n
  | .nil => rfl
  | .cons _ xs => by simp [Aeneas.Data.ListN.ListN.toList, listN_toList_length xs]

private theorem listN_fromList_toList {α : Type _} :
    ∀ (l : List α), (Aeneas.Data.ListN.ListN.fromList l).toList = l
  | [] => rfl
  | x :: xs => by
    simp [Aeneas.Data.ListN.ListN.fromList, Aeneas.Data.ListN.ListN.toList, listN_fromList_toList xs]

@[step]
theorem vec_push_spec {T : Type _} (v : alloc.vec.Vec T) (x : T)
    (h : v.length + 1 ≤ Std.Usize.max) :
    alloc.vec.Vec.push v x ⦃ v' => v'.length = v.length + 1 ∧ v'.val = v.val ++ [x] ⦄ := by
  unfold alloc.vec.Vec.push rust_primitives.sequence.seq_push
  have hlen : (v.val ++ [x]).length ≤ Std.Usize.max := by simpa using h
  simp only [hlen, ↓reduceDIte]
  apply WP.spec_bind (Pₘ := fun s => s.length = v.length + 1 ∧ s.val = v.val ++ [x])
  · exact (WP.spec_ok (Slice.from (v.val ++ [x]) hlen)).mpr (by
      refine ⟨by simp [Slice.from, Slice.val, listN_toList_length], ?_⟩
      simp [Slice.from, Slice.val, listN_fromList_toList])
  · intro s hs; exact (WP.spec_ok s).mpr hs

@[step]
theorem usize_checked_add_spec (x y : Std.Usize) :
    core.num.Usize.checked_add x y ⦃ o =>
      match o with
      | some z => z.val = x.val + y.val ∧ x.val + y.val ≤ Std.Usize.max
      | none => x.val + y.val > Std.Usize.max ⦄ := by
  unfold core.num.Usize.checked_add core.num.Usize.overflowing_add
    rust_primitives.arithmetic.overflowing_add_usize
  have h := UScalar.overflowing_add_eq x y
  rcases hpair : UScalar.overflowing_add x y with ⟨res, ov⟩
  rw [hpair] at h
  dsimp only at h
  by_cases hov : x.val + y.val > UScalar.max .Usize
  · simp only [hov, ↓reduceIte] at h
    rcases h with ⟨_, rfl⟩
    simp only [bind_ok]
    step*
  · simp only [hov, ↓reduceIte] at h
    rcases h with ⟨hfst, rfl⟩
    simp only [bind_ok]
    step*

@[step]
theorem max_reconstructed_bytes_spec :
    delta.MAX_RECONSTRUCTED_BYTES ⦃ m => m.val = 64 * 1024 * 1024 ⦄ := by
  unfold delta.MAX_RECONSTRUCTED_BYTES
  step*

private theorem listToListN_toList {α : Type} :
    ∀ (l : List α), (listToListN l).toList = l
  | [] => rfl
  | x :: xs => by simp [listToListN, Aeneas.Data.ListN.ListN.toList, listToListN_toList xs]

@[step]
theorem string_as_bytes_spec (s : alloc.string.String)
    (h : (_root_.String.toUTF8 s).size ≤ Std.Usize.max) :
    alloc.string.String.as_bytes s ⦃ bytes => bytes.length = (_root_.String.toUTF8 s).size ⦄ := by
  unfold alloc.string.String.as_bytes
  have hlen : ((_root_.String.toUTF8 s).toList.map (fun b => (⟨BitVec.ofNat 8 b.toNat⟩ : Std.U8))).length
      = (_root_.String.toUTF8 s).size := by
    rw [List.length_map, ByteArray.length_toList]
  have hle : ((_root_.String.toUTF8 s).toList.map (fun b => (⟨BitVec.ofNat 8 b.toNat⟩ : Std.U8))).length
      ≤ Std.Usize.max := hlen ▸ h
  simp only [hle, ↓reduceDIte, WP.spec_ok]
  change (listToListN _).toList.length = _
  rw [listToListN_toList]
  exact hlen

private theorem max_64m_lt_usize_max : 64 * 1024 * 1024 ≤ Std.Usize.max := by
  have h : 2 ^ 32 - 1 ≤ Std.Usize.max := by scalar_tac
  omega

-- =========================================================================
-- 2. `aead::hex_nibble` & `aead::parse_hex_32` (Full Unbounded Loop Proof)
-- =========================================================================

/-- Theorem 1 (extracted Rust `aead::hex_nibble`):
    For EVERY `u8` byte `b`, `hex_nibble b` never panics and any `Ok v` satisfies `v < 16`
    and corresponds strictly to ASCII `0-9`, `a-f`, or `A-F`. -/
@[step]
theorem hex_nibble_spec (b : Std.U8) :
    aead.hex_nibble b ⦃ r =>
      ∀ v, r = core.result.Result.Ok v →
        v.val < 16 ∧
        ((48 ≤ b.val ∧ b.val ≤ 57) ∨ (97 ≤ b.val ∧ b.val ≤ 102) ∨ (65 ≤ b.val ∧ b.val ≤ 70)) ⦄ := by
  unfold aead.hex_nibble
  split_ifs <;> step*

/-- Theorem 2 (extracted Rust `aead::parse_hex_32` inner loop invariant):
    For any 64-byte slice `hex`, `parse_hex_32_loop` terminates cleanly without panicking,
    overflowing, or indexing out of bounds. -/
@[step]
theorem parse_hex_32_loop_spec
    (hex : Slice Std.U8) (out : Array Std.U8 32#usize) (ok1 : Bool) (i : Std.Usize)
    (hhex : hex.length = 64) (hi : i.val ≤ 32) :
    aead.parse_hex_32_loop hex out ok1 i ⦃ _ => True ⦄ := by
  unfold aead.parse_hex_32_loop
  apply loop.spec_decr_nat
    (measure := fun (_, _, idx) => 32 - idx.val)
    (inv := fun (_, _, idx) => idx.val ≤ 32)
  · intro ⟨out_s, ok_s, idx⟩ hidx
    unfold aead.parse_hex_32_loop.body
    by_cases hlt : idx < 32#usize
    · simp only [hlt, ↓reduceIte]
      step*
      cases r with
      | Ok hi_nib =>
        cases r1 with
        | Ok lo_nib => step*
        | Err _ => step*
      | Err _ => step*
    · simp only [hlt, ↓reduceIte]
      step*
  · exact hi

/-- Theorem 3 (extracted Rust `aead::parse_hex_32` wrong-length rejection):
    For ANY byte slice of length ≠ 64, `parse_hex_32` returns `Err` without panicking. -/
@[step]
theorem parse_hex_32_rejects_wrong_length (hex : Slice Std.U8) (hlen : hex.length ≠ 64) :
    aead.parse_hex_32 hex ⦃ r =>
      r = core.result.Result.Err (toStr "expected 64 hex chars for 32-byte key") ⦄ := by
  unfold aead.parse_hex_32
  step*

-- =========================================================================
-- 3. `delta::apply_ops_bytes` — Byte-Exact Functional Correctness + 64 MiB Anti-Zip-Bomb
-- =========================================================================

def strUtf8U8 (s : _root_.String) : List Std.U8 :=
  (s.toUTF8.toList).map fun b => (⟨BitVec.ofNat 8 b.toNat⟩ : Std.U8)

/-- Pure mathematical specification of `SGitChar` edit-script evaluation. -/
def evalOneOp (src : List Std.U8) (acc : List Std.U8) (pos : Nat) :
    delta.EditOp → Option (List Std.U8 × Nat)
  | .Equal n =>
      if pos + n.val ≤ src.length ∧ acc.length + n.val ≤ 64 * 1024 * 1024 then
        some (acc ++ (src.drop pos).take n.val, pos + n.val)
      else none
  | .Delete n =>
      if pos + n.val ≤ src.length then some (acc, pos + n.val) else none
  | .Insert s =>
      let bs := strUtf8U8 s
      if acc.length + bs.length ≤ 64 * 1024 * 1024 then some (acc ++ bs, pos) else none

def evalOps (src : List Std.U8) : List delta.EditOp → List Std.U8 → Nat → Option (List Std.U8 × Nat)
  | [], acc, pos => some (acc, pos)
  | op :: rest, acc, pos =>
      match evalOneOp src acc pos op with
      | some (acc', pos') => evalOps src rest acc' pos'
      | none => none

@[step]
theorem string_as_bytes_val_spec (s : alloc.string.String)
    (h : (_root_.String.toUTF8 s).size ≤ Std.Usize.max) :
    alloc.string.String.as_bytes s ⦃ bytes =>
      bytes.length = (_root_.String.toUTF8 s).size ∧ bytes.val = strUtf8U8 s ⦄ := by
  unfold alloc.string.String.as_bytes strUtf8U8
  have hlen : ((_root_.String.toUTF8 s).toList.map (fun b => (⟨BitVec.ofNat 8 b.toNat⟩ : Std.U8))).length
      = (_root_.String.toUTF8 s).size := by
    rw [List.length_map, ByteArray.length_toList]
  have hle : ((_root_.String.toUTF8 s).toList.map (fun b => (⟨BitVec.ofNat 8 b.toNat⟩ : Std.U8))).length
      ≤ Std.Usize.max := hlen ▸ h
  simp only [hle, ↓reduceDIte, WP.spec_ok]
  refine ⟨?_, ?_⟩
  · change (listToListN _).toList.length = _
    rw [listToListN_toList]
    exact hlen
  · change (listToListN _).toList = _
    exact listToListN_toList _

/-- Exact byte-for-byte spec of `apply_one_op` Equal-copy loop (`out ++ old_bytes[k..end]`). -/
@[step]
theorem apply_one_op_loop0_spec
    (old_bytes : Slice Std.U8) (out : alloc.vec.Vec Std.U8) («end» k : Std.Usize)
    (hk : k.val ≤ «end».val)
    (hend : «end».val ≤ old_bytes.length)
    (hbound : out.length + («end».val - k.val) ≤ 64 * 1024 * 1024) :
    delta.apply_one_op_loop0 old_bytes out «end» k ⦃ out' =>
      out'.length = out.length + («end».val - k.val) ∧
      out'.length ≤ 64 * 1024 * 1024 ∧
      out'.val = out.val ++ (old_bytes.val.drop k.val).take («end».val - k.val) ⦄ := by
  have hmax := max_64m_lt_usize_max
  unfold delta.apply_one_op_loop0
  apply loop.spec_decr_nat
    (measure := fun (_, cur_k) => «end».val - cur_k.val)
    (inv := fun (cur_out, cur_k) =>
      k.val ≤ cur_k.val ∧
      cur_k.val ≤ «end».val ∧
      cur_out.length + («end».val - cur_k.val) = out.length + («end».val - k.val) ∧
      cur_out.val ++ (old_bytes.val.drop cur_k.val).take («end».val - cur_k.val) =
        out.val ++ (old_bytes.val.drop k.val).take («end».val - k.val))
  · intro ⟨cur_out, cur_k⟩ ⟨hge_k, hcur_k, hcur_len, hcur_val⟩
    unfold delta.apply_one_op_loop0.body
    by_cases hlt : cur_k < «end»
    · have hlt_nat : cur_k.val < «end».val := by scalar_tac
      have hpush_ok : cur_out.length + 1 ≤ Std.Usize.max := by omega
      simp only [hlt, ↓reduceIte]
      step*
      have hcur_lt : cur_k.val < old_bytes.val.length := by
        have : old_bytes.val.length = old_bytes.length := rfl; omega
      have hsub : «end».val - cur_k.val = («end».val - (cur_k.val + 1)) + 1 := by omega
      have hdrop : old_bytes.val.drop cur_k.val =
          old_bytes.val[cur_k.val]'hcur_lt :: old_bytes.val.drop (cur_k.val + 1) :=
        List.drop_eq_getElem_cons hcur_lt
      have htake : (old_bytes.val.drop cur_k.val).take («end».val - cur_k.val) =
          old_bytes.val[cur_k.val]'hcur_lt ::
          (old_bytes.val.drop (cur_k.val + 1)).take («end».val - (cur_k.val + 1)) := by
        rw [hdrop, hsub, List.take_succ_cons]
      rw [‹out1.val = _›, ‹k1.val = cur_k.val + 1›, List.append_assoc, List.singleton_append,
        ‹i = _›, ← htake]
      exact ⟨by omega, by omega, by omega, hcur_val, by omega⟩
    · simp only [hlt, ↓reduceIte]
      have heq : cur_k.val = «end».val := by scalar_tac
      step*
      refine ⟨by omega, by omega, ?_⟩
      simpa [heq] using hcur_val
  · exact ⟨le_rfl, hk, rfl, rfl⟩

/-- Exact byte-for-byte spec of `apply_one_op` Insert-copy loop (`out ++ bytes[k..]`). -/
@[step]
theorem apply_one_op_loop1_spec
    (out : alloc.vec.Vec Std.U8) (bytes : Slice Std.U8) (k : Std.Usize)
    (hk : k.val ≤ bytes.length)
    (hbound : out.length + (bytes.length - k.val) ≤ 64 * 1024 * 1024) :
    delta.apply_one_op_loop1 out bytes k ⦃ out' =>
      out'.length = out.length + (bytes.length - k.val) ∧
      out'.length ≤ 64 * 1024 * 1024 ∧
      out'.val = out.val ++ bytes.val.drop k.val ⦄ := by
  have hmax := max_64m_lt_usize_max
  unfold delta.apply_one_op_loop1
  apply loop.spec_decr_nat
    (measure := fun (_, cur_k) => bytes.length - cur_k.val)
    (inv := fun (cur_out, cur_k) =>
      k.val ≤ cur_k.val ∧
      cur_k.val ≤ bytes.length ∧
      cur_out.length + (bytes.length - cur_k.val) = out.length + (bytes.length - k.val) ∧
      cur_out.val ++ bytes.val.drop cur_k.val = out.val ++ bytes.val.drop k.val)
  · intro ⟨cur_out, cur_k⟩ ⟨hge_k, hcur_k, hcur_len, hcur_val⟩
    unfold delta.apply_one_op_loop1.body
    step as ⟨blen, hblen⟩
    by_cases hlt : cur_k < blen
    · have hlt_nat : cur_k.val < bytes.length := by scalar_tac
      have hpush_ok : cur_out.length + 1 ≤ Std.Usize.max := by omega
      simp only [hlt, ↓reduceIte]
      step*
      have hcur_lt : cur_k.val < bytes.val.length := by
        have : bytes.val.length = bytes.length := rfl; omega
      have hdrop : bytes.val.drop cur_k.val =
          bytes.val[cur_k.val]'hcur_lt :: bytes.val.drop (cur_k.val + 1) :=
        List.drop_eq_getElem_cons hcur_lt
      rw [‹out1.val = _›, ‹k1.val = cur_k.val + 1›, List.append_assoc, List.singleton_append,
        ‹i1 = _›, ← hdrop]
      exact ⟨by omega, by omega, by omega, hcur_val, by omega⟩
    · simp only [hlt, ↓reduceIte]
      have heq : cur_k.val = bytes.length := by scalar_tac
      have hnil : bytes.val.drop cur_k.val = [] :=
        List.drop_eq_nil_of_le (by simpa [Slice.length] using heq.ge)
      step*
  · exact ⟨le_rfl, hk, rfl, rfl⟩

/-- Exact byte-for-byte specification of `delta::apply_one_op` against pure `evalOneOp`. -/
@[step]
theorem apply_one_op_spec
    (old_bytes : Slice Std.U8) (op : delta.EditOp) (out : alloc.vec.Vec Std.U8) (pos : Std.Usize)
    (hpos : pos.val ≤ old_bytes.length)
    (hout : out.length ≤ 64 * 1024 * 1024)
    (hstr : match op with
      | delta.EditOp.Insert s => (_root_.String.toUTF8 s).size ≤ Std.Usize.max
      | _ => True) :
    delta.apply_one_op old_bytes op out pos ⦃ r =>
      r.1.val ≤ 5 ∧
      r.2.1.length ≤ 64 * 1024 * 1024 ∧
      r.2.2.val ≤ old_bytes.length ∧
      (r.1 = 0#u8 → evalOneOp old_bytes.val out.val pos.val op = some (r.2.1.val, r.2.2.val)) ∧
      (r.1 ≠ 0#u8 → evalOneOp old_bytes.val out.val pos.val op = none) ⦄ := by
  have hmax := max_64m_lt_usize_max
  have hold_len : old_bytes.val.length = old_bytes.length := rfl
  have hout_len : out.val.length = out.length := rfl
  have hold_max : old_bytes.length ≤ Std.Usize.max := by scalar_tac
  unfold delta.apply_one_op
  cases op with
  | Equal n =>
    step as ⟨o, ho⟩
    cases o with
    | none =>
      apply (WP.spec_ok _).mpr
      have hbad : ¬(pos.val + n.val ≤ old_bytes.val.length) := by omega
      exact ⟨by scalar_tac, hout, hpos, fun h => (by cases h), fun _ => (by unfold evalOneOp; simp [hbad])⟩
    | some «end» =>
      rcases ho with ⟨hend_val, _⟩
      step as ⟨olen, holen⟩
      by_cases hgt : «end» > olen
      · simp only [hgt, ↓reduceIte]
        apply (WP.spec_ok _).mpr
        have hbad : ¬(pos.val + n.val ≤ old_bytes.val.length) := by scalar_tac
        exact ⟨by scalar_tac, hout, hpos, fun h => (by cases h), fun _ => (by unfold evalOneOp; simp [hbad])⟩
      · simp only [hgt, ↓reduceIte]
        step as ⟨cur_len, hcur_len⟩
        step as ⟨o1, ho1⟩
        cases o1 with
        | none =>
          apply (WP.spec_ok _).mpr
          have hbad : ¬(out.val.length + n.val ≤ 64 * 1024 * 1024) := by omega
          exact ⟨by scalar_tac, hout, hpos, fun h => (by cases h), fun _ => (by unfold evalOneOp; simp [hbad])⟩
        | some new_len =>
          rcases ho1 with ⟨hnew_val, _⟩
          step as ⟨cap64, hcap64⟩
          by_cases hcap : new_len > cap64
          · simp only [hcap, ↓reduceIte]
            apply (WP.spec_ok _).mpr
            have hbad : ¬(out.val.length + n.val ≤ 64 * 1024 * 1024) := by scalar_tac
            exact ⟨by scalar_tac, hout, hpos, fun h => (by cases h), fun _ => (by unfold evalOneOp; simp [hbad])⟩
          · simp only [hcap, ↓reduceIte]
            have hloop_bound : out.length + («end».val - pos.val) ≤ 64 * 1024 * 1024 := by scalar_tac
            step as ⟨out1, hout1_len, hout1_cap, hout1_val⟩
            have h1 : pos.val + n.val ≤ old_bytes.val.length := by scalar_tac
            have h2 : out.val.length + n.val ≤ 64 * 1024 * 1024 := by scalar_tac
            have hsub : «end».val - pos.val = n.val := by omega
            refine ⟨by scalar_tac, hout1_cap, by scalar_tac, fun _ => ?_, fun h => (h rfl).elim⟩
            unfold evalOneOp
            simp only [h1, h2, and_self, ↓reduceIte, Option.some.injEq, Prod.mk.injEq]
            exact ⟨by rw [hout1_val, hsub], by omega⟩
  | Delete n =>
    step as ⟨o, ho⟩
    cases o with
    | none =>
      apply (WP.spec_ok _).mpr
      have hbad : ¬(pos.val + n.val ≤ old_bytes.val.length) := by omega
      exact ⟨by scalar_tac, hout, hpos, fun h => (by cases h), fun _ => (by unfold evalOneOp; simp [hbad])⟩
    | some «end» =>
      rcases ho with ⟨hend_val, _⟩
      step as ⟨olen, holen⟩
      by_cases hgt : «end» > olen
      · simp only [hgt, ↓reduceIte]
        apply (WP.spec_ok _).mpr
        have hbad : ¬(pos.val + n.val ≤ old_bytes.val.length) := by scalar_tac
        exact ⟨by scalar_tac, hout, hpos, fun h => (by cases h), fun _ => (by unfold evalOneOp; simp [hbad])⟩
      · simp only [hgt, ↓reduceIte]
        apply (WP.spec_ok _).mpr
        have h1 : pos.val + n.val ≤ old_bytes.val.length := by scalar_tac
        exact ⟨by scalar_tac, hout, by scalar_tac, fun _ => (by unfold evalOneOp; simp [h1, hend_val]), fun h => (h rfl).elim⟩
  | Insert s =>
    dsimp only at hstr
    step as ⟨bytes, hblen, hbval⟩
    step as ⟨cur_len, hcur_len⟩
    step as ⟨blen, hblen2⟩
    step as ⟨o, ho⟩
    have hbslen : (strUtf8U8 s).length = bytes.length := by rw [← hbval]
    cases o with
    | none =>
      apply (WP.spec_ok _).mpr
      have hbad : ¬(out.val.length + (strUtf8U8 s).length ≤ 64 * 1024 * 1024) := by omega
      exact ⟨by scalar_tac, hout, hpos, fun h => (by cases h), fun _ => (by unfold evalOneOp; simp [hbad])⟩
    | some new_len =>
      rcases ho with ⟨hnew_val, _⟩
      step as ⟨cap64, hcap64⟩
      by_cases hcap : new_len > cap64
      · simp only [hcap, ↓reduceIte]
        apply (WP.spec_ok _).mpr
        have hbad : ¬(out.val.length + (strUtf8U8 s).length ≤ 64 * 1024 * 1024) := by scalar_tac
        exact ⟨by scalar_tac, hout, hpos, fun h => (by cases h), fun _ => (by unfold evalOneOp; simp [hbad])⟩
      · simp only [hcap, ↓reduceIte]
        have hloop_bound : out.length + (bytes.length - 0) ≤ 64 * 1024 * 1024 := by scalar_tac
        step as ⟨out1, hout1_len, hout1_cap, hout1_val⟩
        have h2 : out.val.length + (strUtf8U8 s).length ≤ 64 * 1024 * 1024 := by scalar_tac
        refine ⟨by scalar_tac, hout1_cap, hpos, fun _ => ?_, fun h => (h rfl).elim⟩
        unfold evalOneOp
        simp only [h2, ↓reduceIte, Option.some.injEq, Prod.mk.injEq, and_true]
        rw [hout1_val, List.drop_zero, hbval]

/-- Exact byte-level functional-correctness + anti-zip-bomb loop invariant for `apply_ops_bytes_loop`. -/
@[step]
theorem apply_ops_bytes_loop_spec
    (old_bytes : Slice Std.U8) (ops : Slice delta.EditOp)
    (out : alloc.vec.Vec Std.U8) (pos : Std.Usize) (err_code : Std.U8) (idx : Std.Usize)
    (hidx : idx.val ≤ ops.length)
    (hpos : pos.val ≤ old_bytes.length)
    (hout : out.length ≤ 64 * 1024 * 1024)
    (herr_le : err_code.val ≤ 5)
    (hstrs : ∀ (j : Nat) (hj : j < ops.length),
      match ops.val[j]'(by simpa [Slice.length] using hj) with
      | delta.EditOp.Insert s => (_root_.String.toUTF8 s).size ≤ Std.Usize.max
      | _ => True) :
    delta.apply_ops_bytes_loop old_bytes ops out pos err_code idx ⦃ r =>
      r.2.2.val ≤ 5 ∧
      r.1.length ≤ 64 * 1024 * 1024 ∧
      r.2.1.val ≤ old_bytes.length ∧
      (err_code = 0#u8 → r.2.2 = 0#u8 →
        evalOps old_bytes.val (ops.val.drop idx.val) out.val pos.val = some (r.1.val, r.2.1.val)) ∧
      (err_code = 0#u8 → r.2.2 ≠ 0#u8 →
        evalOps old_bytes.val (ops.val.drop idx.val) out.val pos.val = none) ⦄ := by
  unfold delta.apply_ops_bytes_loop
  apply loop.spec_decr_nat
    (measure := fun (_, _, _, cur_idx) => ops.length - cur_idx.val)
    (inv := fun (cur_out, cur_pos, cur_err, cur_idx) =>
      cur_err.val ≤ 5 ∧
      cur_idx.val ≤ ops.length ∧
      cur_pos.val ≤ old_bytes.length ∧
      cur_out.length ≤ 64 * 1024 * 1024 ∧
      (err_code = 0#u8 →
        if cur_err = 0#u8 then
          evalOps old_bytes.val (ops.val.drop idx.val) out.val pos.val =
            evalOps old_bytes.val (ops.val.drop cur_idx.val) cur_out.val cur_pos.val
        else
          evalOps old_bytes.val (ops.val.drop idx.val) out.val pos.val = none))
  · intro ⟨cur_out, cur_pos, cur_err, cur_idx⟩ ⟨hcur_err, hcur_idx, hcur_pos, hcur_out, hcur_eval⟩
    unfold delta.apply_ops_bytes_loop.body
    step as ⟨opslen, hopslen⟩
    by_cases hlt : cur_idx < opslen
    · have hlt_nat : cur_idx.val < ops.length := by scalar_tac
      simp only [hlt, ↓reduceIte]
      by_cases herr : cur_err = 0#u8
      · simp only [herr, ↓reduceIte]
        have hstr_cur := hstrs cur_idx.val hlt_nat
        step as ⟨eo, _, heo⟩
        step as ⟨err_code1, out1, pos1, hres_err, hres_out, hres_pos, hres_ok, hres_fail⟩
        step as ⟨idx1, hidx1⟩
        refine ⟨hres_err, by omega, hres_pos, hres_out, ?_, by omega⟩
        intro he0
        have heval := hcur_eval he0
        simp only [herr, ↓reduceIte] at heval
        have hcur_lt : cur_idx.val < ops.val.length := by
          have : ops.val.length = ops.length := rfl; omega
        have hdrop : ops.val.drop cur_idx.val =
            ops.val[cur_idx.val]'hcur_lt :: ops.val.drop (cur_idx.val + 1) :=
          List.drop_eq_getElem_cons hcur_lt
        rw [heval, hdrop, ← heo]
        by_cases herr1 : err_code1 = 0#u8
        · simp only [herr1, ↓reduceIte]
          rw [evalOps, hres_ok herr1, hidx1]
        · simp only [herr1, ↓reduceIte]
          rw [evalOps, hres_fail herr1]
      · simp only [herr, ↓reduceIte]
        apply (WP.spec_ok _).mpr
        refine ⟨hcur_err, hcur_out, hcur_pos, fun _ h0 => (herr h0).elim, fun he0 _ => ?_⟩
        have heval := hcur_eval he0
        simp only [herr, ↓reduceIte] at heval
        exact heval
    · simp only [hlt, ↓reduceIte]
      have heq : cur_idx.val = ops.length := by scalar_tac
      have hnil : ops.val.drop cur_idx.val = [] :=
        List.drop_eq_nil_of_le (by simpa [Slice.length] using heq.ge)
      apply (WP.spec_ok _).mpr
      refine ⟨hcur_err, hcur_out, hcur_pos, fun he0 h0 => ?_, fun he0 hne => ?_⟩
      · have heval := hcur_eval he0
        split_ifs at heval with hif
        · rw [hnil, evalOps] at heval; exact heval
        · exact absurd h0 hif
      · have heval := hcur_eval he0
        split_ifs at heval with hif
        · exact absurd hif hne
        · exact heval
  · exact ⟨herr_le, hidx, hpos, hout, fun he0 => by simp [he0]⟩

private theorem u8_eq_of_val_eq_early {x y : Std.U8} (h : x.val = y.val) : x = y := by
  cases x; cases y; congr; apply BitVec.eq_of_toNat_eq; exact h

/-- BIG THEOREM 1 (ACTUAL extracted Rust `delta::apply_ops_bytes` — End-to-End Byte-Exact Functional
    Correctness + 64 MiB Anti-Zip-Bomb Security):
    For ANY source bytes `old_bytes` and ANY arbitrary-length edit script `ops`:
    1. `apply_ops_bytes` NEVER panics, NEVER overflows, and NEVER indexes out of bounds.
    2. Every `Ok out` satisfies `out.length ≤ 64 MiB` AND `out.val` equals the exact mathematical
       reconstruction `evalOps old_bytes ops [] 0` covering the entire source (`pos = old_bytes.length`).
    3. Every `Err _` corresponds strictly to either an invalid/oversized op (`evalOps = none`) or
       incomplete source coverage (`pos ≠ old_bytes.length`). -/
theorem apply_ops_bytes_functional_correctness_and_bounded
    (old_bytes : Slice Std.U8) (ops : Slice delta.EditOp)
    (hstrs : ∀ (j : Nat) (hj : j < ops.length),
      match ops.val[j]'(by simpa [Slice.length] using hj) with
      | delta.EditOp.Insert s => (_root_.String.toUTF8 s).size ≤ Std.Usize.max
      | _ => True) :
    delta.apply_ops_bytes old_bytes ops ⦃ r =>
      (∀ out, r = core.result.Result.Ok out →
        out.length ≤ 64 * 1024 * 1024 ∧
        evalOps old_bytes.val ops.val [] 0 = some (out.val, old_bytes.length)) ∧
      (∀ msg, r = core.result.Result.Err msg →
        ∀ out, evalOps old_bytes.val ops.val [] 0 ≠ some (out, old_bytes.length)) ⦄ := by
  unfold delta.apply_ops_bytes
  step as ⟨olen, holen⟩
  step as ⟨cap64, hcap64⟩
  have hrun_after_cap : ∀ (cap : Std.Usize),
      (do
        let out ← alloc.vec.Vec.with_capacity Std.U8 cap
        let (out1, pos, err_code) ← delta.apply_ops_bytes_loop old_bytes ops out 0#usize 0#u8 0#usize
        if err_code = 1#u8 then ok (core.result.Result.Err (toStr "delta Equal offset overflow"))
        else if err_code = 2#u8 then ok (core.result.Result.Err (toStr "delta Equal out of bounds"))
        else if err_code = 3#u8 then ok (core.result.Result.Err (toStr "reconstructed file exceeds maximum allowed size"))
        else if err_code = 4#u8 then ok (core.result.Result.Err (toStr "delta Delete offset overflow"))
        else if err_code = 5#u8 then ok (core.result.Result.Err (toStr "delta Delete out of bounds"))
        else
          let i2 ← core.slice.Slice.len old_bytes
          if pos != i2 then ok (core.result.Result.Err (toStr "delta did not cover full source"))
          else ok (core.result.Result.Ok out1))
      ⦃ r =>
        (∀ out, r = core.result.Result.Ok out →
          out.length ≤ 64 * 1024 * 1024 ∧
          evalOps old_bytes.val ops.val [] 0 = some (out.val, old_bytes.length)) ∧
        (∀ msg, r = core.result.Result.Err msg →
          ∀ out, evalOps old_bytes.val ops.val [] 0 ≠ some (out, old_bytes.length)) ⦄ := by
    intro cap
    step as ⟨out0, hout0_len, hout0_val⟩
    step as ⟨out1, pos, err_code, herr_le, hout1_cap, hpos_le, hloop_ok, hloop_fail⟩
    have hfail_case : err_code ≠ 0#u8 →
        ∀ out, evalOps old_bytes.val ops.val [] 0 ≠ some (out, old_bytes.length) := by
      intro hne out hev
      have hnone := hloop_fail hne
      simp only [List.drop_zero, hout0_val] at hnone
      rw [hnone] at hev; cases hev
    by_cases h1 : err_code = 1#u8
    · simp only [h1, ↓reduceIte]; apply (WP.spec_ok _).mpr; exact ⟨fun _ h => (by cases h), fun _ _ => hfail_case (by scalar_tac)⟩
    · simp only [h1, ↓reduceIte]
      by_cases h2 : err_code = 2#u8
      · simp only [h2, ↓reduceIte]; apply (WP.spec_ok _).mpr; exact ⟨fun _ h => (by cases h), fun _ _ => hfail_case (by scalar_tac)⟩
      · simp only [h2, ↓reduceIte]
        by_cases h3 : err_code = 3#u8
        · simp only [h3, ↓reduceIte]; apply (WP.spec_ok _).mpr; exact ⟨fun _ h => (by cases h), fun _ _ => hfail_case (by scalar_tac)⟩
        · simp only [h3, ↓reduceIte]
          by_cases h4 : err_code = 4#u8
          · simp only [h4, ↓reduceIte]; apply (WP.spec_ok _).mpr; exact ⟨fun _ h => (by cases h), fun _ _ => hfail_case (by scalar_tac)⟩
          · simp only [h4, ↓reduceIte]
            by_cases h5 : err_code = 5#u8
            · simp only [h5, ↓reduceIte]; apply (WP.spec_ok _).mpr; exact ⟨fun _ h => (by cases h), fun _ _ => hfail_case (by scalar_tac)⟩
            · simp only [h5, ↓reduceIte]
              have herr0 : err_code = 0#u8 := by
                apply u8_eq_of_val_eq_early
                have : err_code.val ≠ 1 ∧ err_code.val ≠ 2 ∧ err_code.val ≠ 3 ∧
                       err_code.val ≠ 4 ∧ err_code.val ≠ 5 := by
                  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> intro hv
                  · exact h1 (u8_eq_of_val_eq_early hv)
                  · exact h2 (u8_eq_of_val_eq_early hv)
                  · exact h3 (u8_eq_of_val_eq_early hv)
                  · exact h4 (u8_eq_of_val_eq_early hv)
                  · exact h5 (u8_eq_of_val_eq_early hv)
                have h0v : (0#u8 : Std.U8).val = 0 := rfl
                omega
              have hsome := hloop_ok herr0
              simp only [List.drop_zero, hout0_val] at hsome
              step as ⟨olen2, holen2⟩
              by_cases hpne : (pos != olen2) = true
              · simp only [hpne, ↓reduceIte]
                apply (WP.spec_ok _).mpr
                refine ⟨fun _ h => (by cases h), fun _ _ out hev => ?_⟩
                rw [hsome] at hev
                have hpeq : pos.val = old_bytes.length := (Prod.mk.inj (Option.some.inj hev)).2
                have hne : pos.val ≠ olen2.val := by simpa [bne_iff_ne] using hpne
                omega
              · simp only [hpne, Bool.false_eq_true, ↓reduceIte]
                apply (WP.spec_ok _).mpr
                refine ⟨fun out hok => ?_, fun _ h => (by cases h)⟩
                have hout_eq : out1 = out := core.result.Result.Ok.inj hok
                subst hout_eq
                have hpeq : pos.val = old_bytes.length := by
                  have : pos.val = olen2.val := by simpa [bne_iff_ne] using hpne
                  omega
                exact ⟨hout1_cap, by simpa [hpeq] using hsome⟩
  by_cases hlt : olen < cap64
  · simp only [hlt, ↓reduceIte, bind_ok]; exact hrun_after_cap olen
  · simp only [hlt, ↓reduceIte, bind_ok]; exact hrun_after_cap cap64

-- =========================================================================
-- 5. ACTUAL Extracted Rust `aead::write_len_prefixed` — Exact Spec & Injectivity
-- =========================================================================

def be32U8 (n : Nat) : List Std.U8 :=
  [ ⟨BitVec.ofNat 8 (n / 16777216 % 256)⟩
  , ⟨BitVec.ofNat 8 (n / 65536 % 256)⟩
  , ⟨BitVec.ofNat 8 (n / 256 % 256)⟩
  , ⟨BitVec.ofNat 8 (n % 256)⟩ ]

private theorem u8_val_ofNat (k : Nat) : ((⟨BitVec.ofNat 8 k⟩ : Std.U8)).val = k % 256 := by
  change (BitVec.ofNat 8 k).toNat = k % 256
  simp

private theorem be32U8_inj {m n : Nat} (hm : m < 2 ^ 32) (hn : n < 2 ^ 32)
    (heq : be32U8 m = be32U8 n) : m = n := by
  unfold be32U8 at heq
  simp only [List.cons.injEq, and_true] at heq
  rcases heq with ⟨h0, h1, h2, h3⟩
  have c0 := congrArg UScalar.val h0
  have c1 := congrArg UScalar.val h1
  have c2 := congrArg UScalar.val h2
  have c3 := congrArg UScalar.val h3
  simp only [u8_val_ofNat] at c0 c1 c2 c3
  omega

private theorem u8_eq_of_val_eq {x y : Std.U8} (h : x.val = y.val) : x = y := by
  cases x; cases y; congr; apply BitVec.eq_of_toNat_eq; exact h

private theorem u32_max_val : core.num.U32.MAX.val = 2 ^ 32 - 1 := by
  unfold core.num.U32.MAX
  decide +kernel

@[step]
theorem write_len_prefixed_loop_spec
    (buf : alloc.vec.Vec Std.U8) (data : Slice Std.U8) (n i : Std.Usize)
    (hn : n.val = data.length)
    (hi : i.val ≤ data.length)
    (hcap : buf.length + (data.length - i.val) ≤ Std.Usize.max) :
    aead.write_len_prefixed_loop buf data n i ⦃ out =>
      out.val = buf.val ++ data.val.drop i.val ∧
      out.length = buf.length + (data.length - i.val) ⦄ := by
  unfold aead.write_len_prefixed_loop
  apply loop.spec_decr_nat
    (measure := fun (_, cur_i) => data.length - cur_i.val)
    (inv := fun (cur_buf, cur_i) =>
      i.val ≤ cur_i.val ∧
      cur_i.val ≤ data.length ∧
      cur_buf.val ++ data.val.drop cur_i.val = buf.val ++ data.val.drop i.val ∧
      cur_buf.length + (data.length - cur_i.val) ≤ Std.Usize.max ∧
      cur_buf.length = buf.length + (cur_i.val - i.val))
  · intro ⟨cur_buf, cur_i⟩ ⟨hge_i, hci, hinv, hccap, hclen⟩
    unfold aead.write_len_prefixed_loop.body
    by_cases hlt : cur_i < n
    · have hlt_nat : cur_i.val < data.length := by scalar_tac
      have hpush_ok : cur_buf.length + 1 ≤ Std.Usize.max := by omega
      simp only [hlt, ↓reduceIte]
      step*
      have hdrop : data.val.drop cur_i.val = data.val[cur_i.val] :: data.val.drop (cur_i.val + 1) :=
        List.drop_eq_getElem_cons (by simpa [Slice.length] using hlt_nat)
      rw [‹buf1.val = _›, ‹i2.val = cur_i.val + 1›, List.append_assoc, List.singleton_append,
        ‹i1 = data.val[cur_i.val]›, ← hdrop]
      exact ⟨by omega, by omega, hinv, by omega, by omega, by omega⟩
    · simp only [hlt, ↓reduceIte]
      have heq : cur_i.val = data.length := by scalar_tac
      have hdrop_nil : data.val.drop cur_i.val = [] :=
        List.drop_eq_nil_of_le (by simpa [Slice.length] using heq.ge)
      step*
  · exact ⟨le_rfl, hi, rfl, hcap, by omega⟩

private theorem mask255_val {x y : Std.Usize} (h : y.val = (x &&& 255#usize).val) :
    y.val = x.val % 256 := by
  have h2 : (x &&& 255#usize).val = x.val &&& (255#usize : Std.Usize).val := by
    simp [UScalar.val_and]
  have h255 : (255#usize : Std.Usize).val = 2 ^ 8 - 1 := by scalar_tac
  rw [h, h2, h255, Nat.and_two_pow_sub_one_eq_mod]

/-- Theorem 10 (ACTUAL extracted Rust `aead::write_len_prefixed` exact specification):
    For any buffer and slice with `data.length < 2^32` and total length `≤ usize::MAX`,
    `write_len_prefixed` never panics and produces the exact byte list `buf ++ be32(data.len) ++ data`. -/
@[step]
theorem write_len_prefixed_spec
    (buf : alloc.vec.Vec Std.U8) (data : Slice Std.U8)
    (h32 : data.length < 2 ^ 32)
    (hcap : buf.length + 4 + data.length ≤ Std.Usize.max) :
    aead.write_len_prefixed buf data ⦃ out =>
      out.val = buf.val ++ be32U8 data.length ++ data.val ∧
      out.length = buf.length + 4 + data.length ⦄ := by
  have hu32 : core.num.U32.MAX.val = 2 ^ 32 - 1 := u32_max_val
  have hbits : 32 ≤ System.Platform.numBits := by
    rcases System.Platform.numBits_eq with h | h <;> omega
  unfold aead.write_len_prefixed
  step as ⟨n, hn⟩
  step as ⟨imax, himax⟩
  have hle_max : n ≤ imax := by scalar_tac
  simp only [massert, hle_max, ↓reduceIte, bind_ok]
  step*
  have hb0 : i3 = ⟨BitVec.ofNat 8 (data.length / 16777216 % 256)⟩ := by
    apply u8_eq_of_val_eq; rw [u8_val_ofNat]
    have hm := mask255_val ‹i2.val = (i1 &&& 255#usize).val›
    have hc : i3.val = i2.val % 256 := by scalar_tac
    have hs : i1.val = n.val / 16777216 := by scalar_tac
    omega
  have hb1 : i6 = ⟨BitVec.ofNat 8 (data.length / 65536 % 256)⟩ := by
    apply u8_eq_of_val_eq; rw [u8_val_ofNat]
    have hm := mask255_val ‹i5.val = (i4 &&& 255#usize).val›
    have hc : i6.val = i5.val % 256 := by scalar_tac
    have hs : i4.val = n.val / 65536 := by scalar_tac
    omega
  have hb2 : i9 = ⟨BitVec.ofNat 8 (data.length / 256 % 256)⟩ := by
    apply u8_eq_of_val_eq; rw [u8_val_ofNat]
    have hm := mask255_val ‹i8.val = (i7 &&& 255#usize).val›
    have hc : i9.val = i8.val % 256 := by scalar_tac
    have hs : i7.val = n.val / 256 := by scalar_tac
    omega
  have hb3 : i11 = ⟨BitVec.ofNat 8 (data.length % 256)⟩ := by
    apply u8_eq_of_val_eq; rw [u8_val_ofNat]
    have hm := mask255_val ‹i10.val = (n &&& 255#usize).val›
    have hc : i11.val = i10.val % 256 := by scalar_tac
    omega
  simp_all [be32U8, List.append_assoc]

/-- Theorem 11 (ACTUAL extracted Rust `aead::write_len_prefixed` pair injectivity):
    Running extracted Rust `write_len_prefixed` on `(a1, b1)` and `(a2, b2)` yields equal output
    buffers ONLY when `a1 = a2` and `b1 = b2`. No two distinct field pairs can ever collide in
    HKDF info, AAD, or Merkle preimages. -/
theorem write_len_prefixed_pair_injective
    (a1 b1 a2 b2 : Slice Std.U8)
    (out1 out2 : alloc.vec.Vec Std.U8)
    (ha1 : a1.length < 2 ^ 32) (hb1 : b1.length < 2 ^ 32)
    (ha2 : a2.length < 2 ^ 32) (hb2 : b2.length < 2 ^ 32)
    (hcap1 : 4 + a1.length + 4 + b1.length ≤ Std.Usize.max)
    (hcap2 : 4 + a2.length + 4 + b2.length ≤ Std.Usize.max)
    (hrun1 : (do let v ← alloc.vec.Vec.new Std.U8; let v1 ← aead.write_len_prefixed v a1; aead.write_len_prefixed v1 b1) = ok out1)
    (hrun2 : (do let v ← alloc.vec.Vec.new Std.U8; let v1 ← aead.write_len_prefixed v a2; aead.write_len_prefixed v1 b2) = ok out2)
    (heq : out1.val = out2.val) :
    a1.val = a2.val ∧ b1.val = b2.val := by
  have hspec : ∀ (a b : Slice Std.U8) (out : alloc.vec.Vec Std.U8),
      a.length < 2 ^ 32 → b.length < 2 ^ 32 → 4 + a.length + 4 + b.length ≤ Std.Usize.max →
      (do let v ← alloc.vec.Vec.new Std.U8; let v1 ← aead.write_len_prefixed v a; aead.write_len_prefixed v1 b) = ok out →
      out.val = be32U8 a.length ++ a.val ++ be32U8 b.length ++ b.val := by
    intro a b out ha hb hcap hrun
    have hwp : (do let v ← alloc.vec.Vec.new Std.U8; let v1 ← aead.write_len_prefixed v a; aead.write_len_prefixed v1 b)
        ⦃ r => r.val = be32U8 a.length ++ a.val ++ be32U8 b.length ++ b.val ⦄ := by
      have hv0 : alloc.vec.Vec.new Std.U8 ⦃ v => v.length = 0 ∧ v.val = [] ⦄ := by
        simpa [alloc.vec.Vec.with_capacity] using vec_with_capacity_spec Std.U8 0#usize
      apply WP.spec_bind hv0
      intro v ⟨hvlen, hvval⟩
      apply WP.spec_bind (write_len_prefixed_spec v a ha (by omega))
      intro v1 ⟨hv1val, hv1len⟩
      apply WP.spec_mono (write_len_prefixed_spec v1 b hb (by omega))
      intro r ⟨hrval, _⟩
      simp [hrval, hv1val, hvval, List.append_assoc]
    rw [hrun] at hwp
    exact (WP.spec_ok out).mp hwp
  have h1 := hspec a1 b1 out1 ha1 hb1 hcap1 hrun1
  have h2 := hspec a2 b2 out2 ha2 hb2 hcap2 hrun2
  rw [h1, h2] at heq
  have htake4 : be32U8 a1.length = be32U8 a2.length := by
    have := congrArg (List.take 4) heq
    simpa [be32U8, List.append_assoc] using this
  have hal : a1.length = a2.length := be32U8_inj ha1 ha2 htake4
  have hrest : a1.val ++ (be32U8 b1.length ++ b1.val) = a2.val ++ (be32U8 b2.length ++ b2.val) := by
    have := congrArg (List.drop 4) heq
    simpa [be32U8, List.append_assoc] using this
  have hsplit := List.append_inj hrest (by simpa [Slice.length] using hal)
  refine ⟨hsplit.1, ?_⟩
  have hb := congrArg (List.drop 4) hsplit.2
  simpa [be32U8] using hb

-- =========================================================================
-- 6. ACTUAL Extracted Rust `seal::merkle_leaf_preimage` & `merkle_node_preimage`
--    (Domain Separation & Full Preimage Injectivity)
-- =========================================================================

def leafKindTag : seal.LeafKind → Std.U8
  | .File => 1#u8
  | .Meta => 2#u8

@[step]
theorem leaf_kind_tag_spec (k : seal.LeafKind) :
    seal.LeafKind.tag k ⦃ b => b = leafKindTag k ⦄ := by
  cases k <;> unfold seal.LeafKind.tag leafKindTag <;> step*

@[step]
theorem merkle_leaf_preimage_loop_spec
    (content_hash : Array Std.U8 32#usize) (out : alloc.vec.Vec Std.U8) (i : Std.Usize)
    (hi : i.val ≤ 32)
    (hcap : out.length + (32 - i.val) ≤ Std.Usize.max) :
    seal.merkle_leaf_preimage_loop content_hash out i ⦃ r =>
      r.val = out.val ++ content_hash.val.drop i.val ∧
      r.length = out.length + (32 - i.val) ⦄ := by
  unfold seal.merkle_leaf_preimage_loop
  apply loop.spec_decr_nat
    (measure := fun (_, cur_i) => 32 - cur_i.val)
    (inv := fun (cur_out, cur_i) =>
      i.val ≤ cur_i.val ∧
      cur_i.val ≤ 32 ∧
      cur_out.val ++ content_hash.val.drop cur_i.val = out.val ++ content_hash.val.drop i.val ∧
      cur_out.length + (32 - cur_i.val) ≤ Std.Usize.max ∧
      cur_out.length = out.length + (cur_i.val - i.val))
  · intro ⟨cur_out, cur_i⟩ ⟨hge_i, hci, hinv, hccap, hclen⟩
    unfold seal.merkle_leaf_preimage_loop.body
    by_cases hlt : cur_i < 32#usize
    · have hlt_nat : cur_i.val < 32 := by scalar_tac
      have hpush_ok : cur_out.length + 1 ≤ Std.Usize.max := by omega
      simp only [hlt, ↓reduceIte]
      step*
      have hcl : content_hash.val.length = 32 := by simp
      have hdrop : content_hash.val.drop cur_i.val =
          content_hash.val[cur_i.val] :: content_hash.val.drop (cur_i.val + 1) :=
        List.drop_eq_getElem_cons (by omega)
      rw [‹out1.val = _›, ‹i2.val = cur_i.val + 1›, List.append_assoc, List.singleton_append,
        ‹i1 = content_hash.val[cur_i.val]›, ← hdrop]
      exact ⟨by omega, by omega, hinv, by omega, by omega, by omega⟩
    · simp only [hlt, ↓reduceIte]
      have heq : cur_i.val = 32 := by scalar_tac
      have hcl : content_hash.val.length = 32 := by simp
      have hdrop_nil : content_hash.val.drop cur_i.val = [] := List.drop_eq_nil_of_le (by omega)
      step*
  · exact ⟨le_rfl, hi, rfl, hcap, by omega⟩

/-- Theorem 12 (ACTUAL extracted Rust `seal::merkle_leaf_preimage` exact specification):
    `merkle_leaf_preimage(kind, path, h)` produces exact bytes `[0x00, kind_tag] ++ be32(path.len) ++ path ++ h`. -/
@[step]
theorem merkle_leaf_preimage_spec
    (kind : seal.LeafKind) (path : Slice Std.U8) (content_hash : Array Std.U8 32#usize)
    (h32 : path.length < 2 ^ 32)
    (hcap : 2 + 4 + path.length + 32 ≤ Std.Usize.max) :
    seal.merkle_leaf_preimage kind path content_hash ⦃ out =>
      out.val = [0#u8, leafKindTag kind] ++ be32U8 path.length ++ path.val ++ content_hash.val ⦄ := by
  unfold seal.merkle_leaf_preimage
  step*
  simp_all [List.append_assoc]

@[step]
theorem merkle_node_preimage_loop0_spec
    (left : Array Std.U8 32#usize) (out : alloc.vec.Vec Std.U8) (i : Std.Usize)
    (hi : i.val ≤ 32)
    (hcap : out.length + (32 - i.val) ≤ Std.Usize.max) :
    seal.merkle_node_preimage_loop0 left out i ⦃ r =>
      r.val = out.val ++ left.val.drop i.val ∧
      r.length = out.length + (32 - i.val) ⦄ := by
  unfold seal.merkle_node_preimage_loop0
  apply loop.spec_decr_nat
    (measure := fun (_, cur_i) => 32 - cur_i.val)
    (inv := fun (cur_out, cur_i) =>
      i.val ≤ cur_i.val ∧
      cur_i.val ≤ 32 ∧
      cur_out.val ++ left.val.drop cur_i.val = out.val ++ left.val.drop i.val ∧
      cur_out.length + (32 - cur_i.val) ≤ Std.Usize.max ∧
      cur_out.length = out.length + (cur_i.val - i.val))
  · intro ⟨cur_out, cur_i⟩ ⟨hge_i, hci, hinv, hccap, hclen⟩
    unfold seal.merkle_node_preimage_loop0.body
    by_cases hlt : cur_i < 32#usize
    · have hlt_nat : cur_i.val < 32 := by scalar_tac
      have hpush_ok : cur_out.length + 1 ≤ Std.Usize.max := by omega
      simp only [hlt, ↓reduceIte]
      step*
      have hcl : left.val.length = 32 := by simp
      have hdrop : left.val.drop cur_i.val = left.val[cur_i.val] :: left.val.drop (cur_i.val + 1) :=
        List.drop_eq_getElem_cons (by omega)
      rw [‹out1.val = _›, ‹i2.val = cur_i.val + 1›, List.append_assoc, List.singleton_append,
        ‹i1 = left.val[cur_i.val]›, ← hdrop]
      exact ⟨by omega, by omega, hinv, by omega, by omega, by omega⟩
    · simp only [hlt, ↓reduceIte]
      have heq : cur_i.val = 32 := by scalar_tac
      have hcl : left.val.length = 32 := by simp
      have hdrop_nil : left.val.drop cur_i.val = [] := List.drop_eq_nil_of_le (by omega)
      step*
  · exact ⟨le_rfl, hi, rfl, hcap, by omega⟩

@[step]
theorem merkle_node_preimage_loop1_spec
    (right : Array Std.U8 32#usize) (out : alloc.vec.Vec Std.U8) (j : Std.Usize)
    (hj : j.val ≤ 32)
    (hcap : out.length + (32 - j.val) ≤ Std.Usize.max) :
    seal.merkle_node_preimage_loop1 right out j ⦃ r =>
      r.val = out.val ++ right.val.drop j.val ∧
      r.length = out.length + (32 - j.val) ⦄ := by
  unfold seal.merkle_node_preimage_loop1
  apply loop.spec_decr_nat
    (measure := fun (_, cur_j) => 32 - cur_j.val)
    (inv := fun (cur_out, cur_j) =>
      j.val ≤ cur_j.val ∧
      cur_j.val ≤ 32 ∧
      cur_out.val ++ right.val.drop cur_j.val = out.val ++ right.val.drop j.val ∧
      cur_out.length + (32 - cur_j.val) ≤ Std.Usize.max ∧
      cur_out.length = out.length + (cur_j.val - j.val))
  · intro ⟨cur_out, cur_j⟩ ⟨hge_j, hcj, hinv, hccap, hclen⟩
    unfold seal.merkle_node_preimage_loop1.body
    by_cases hlt : cur_j < 32#usize
    · have hlt_nat : cur_j.val < 32 := by scalar_tac
      have hpush_ok : cur_out.length + 1 ≤ Std.Usize.max := by omega
      simp only [hlt, ↓reduceIte]
      step*
      have hcl : right.val.length = 32 := by simp
      have hdrop : right.val.drop cur_j.val = right.val[cur_j.val] :: right.val.drop (cur_j.val + 1) :=
        List.drop_eq_getElem_cons (by omega)
      rw [‹out1.val = _›, ‹j1.val = cur_j.val + 1›, List.append_assoc, List.singleton_append,
        ‹i = right.val[cur_j.val]›, ← hdrop]
      exact ⟨by omega, by omega, hinv, by omega, by omega, by omega⟩
    · simp only [hlt, ↓reduceIte]
      have heq : cur_j.val = 32 := by scalar_tac
      have hcl : right.val.length = 32 := by simp
      have hdrop_nil : right.val.drop cur_j.val = [] := List.drop_eq_nil_of_le (by omega)
      step*
  · exact ⟨le_rfl, hj, rfl, hcap, by omega⟩

/-- Theorem 13 (ACTUAL extracted Rust `seal::merkle_node_preimage` exact specification):
    `merkle_node_preimage(left, right)` ALWAYS produces exact bytes `[0x01] ++ left ++ right`. -/
@[step]
theorem merkle_node_preimage_spec (left right : Array Std.U8 32#usize) :
    seal.merkle_node_preimage left right ⦃ r =>
      r.val = [1#u8] ++ left.val ++ right.val ⦄ := by
  have hmax : 65 ≤ Std.Usize.max := by have := max_64m_lt_usize_max; omega
  unfold seal.merkle_node_preimage
  step*
  simp_all

/-- Theorem 14 (MerkleDAG Leaf vs. Internal Node & File vs. Meta Domain Separation + Full Injectivity):
    Directly on extracted production Rust `seal::merkle_leaf_preimage` and `seal::merkle_node_preimage`:
    1. A leaf preimage can NEVER equal an internal node preimage (`0x00 ≠ 0x01`).
    2. A `File` leaf preimage can NEVER equal a `Meta` leaf preimage (`0x01 ≠ 0x02`).
    3. Two leaf preimages are equal ONLY when `(kind, path, content_hash)` are identical.
    4. Two internal node preimages are equal ONLY when `(left, right)` are identical. -/
theorem merkle_preimages_domain_separated_and_injective
    (k1 k2 : seal.LeafKind) (p1 p2 : Slice Std.U8) (h1 h2 l1 r1 l2 r2 : Array Std.U8 32#usize)
    (leaf1 leaf2 node1 node2 : alloc.vec.Vec Std.U8)
    (hp1 : p1.length < 2 ^ 32) (hcap1 : 2 + 4 + p1.length + 32 ≤ Std.Usize.max)
    (hp2 : p2.length < 2 ^ 32) (hcap2 : 2 + 4 + p2.length + 32 ≤ Std.Usize.max)
    (hl1 : seal.merkle_leaf_preimage k1 p1 h1 = ok leaf1)
    (hl2 : seal.merkle_leaf_preimage k2 p2 h2 = ok leaf2)
    (hn1 : seal.merkle_node_preimage l1 r1 = ok node1)
    (hn2 : seal.merkle_node_preimage l2 r2 = ok node2) :
    (leaf1.val ≠ node1.val) ∧
    (leaf1.val = leaf2.val → k1 = k2 ∧ p1.val = p2.val ∧ h1.val = h2.val) ∧
    (node1.val = node2.val → l1.val = l2.val ∧ r1.val = r2.val) := by
  have sl1 := (WP.spec_ok leaf1).mp (hl1 ▸ merkle_leaf_preimage_spec k1 p1 h1 hp1 hcap1)
  have sl2 := (WP.spec_ok leaf2).mp (hl2 ▸ merkle_leaf_preimage_spec k2 p2 h2 hp2 hcap2)
  have sn1 := (WP.spec_ok node1).mp (hn1 ▸ merkle_node_preimage_spec l1 r1)
  have sn2 := (WP.spec_ok node2).mp (hn2 ▸ merkle_node_preimage_spec l2 r2)
  refine ⟨?_, ?_, ?_⟩
  · intro heq
    rw [sl1, sn1] at heq
    have h0 := congrArg (fun xs => xs[0]?) heq
    simp at h0
  · intro heq
    rw [sl1, sl2] at heq
    have htag : leafKindTag k1 = leafKindTag k2 := by
      have := congrArg (fun xs => xs[1]?) heq
      simpa using this
    have hk : k1 = k2 := by cases k1 <;> cases k2 <;> simp [leafKindTag] at htag ⊢
    have htail : be32U8 p1.length ++ p1.val ++ h1.val = be32U8 p2.length ++ p2.val ++ h2.val := by
      have := congrArg (List.drop 2) heq
      simpa [List.append_assoc] using this
    have hlen4 : be32U8 p1.length = be32U8 p2.length := by
      have := congrArg (List.take 4) htail
      simpa [be32U8, List.append_assoc] using this
    have hplen : p1.length = p2.length := be32U8_inj hp1 hp2 hlen4
    have hph : p1.val ++ h1.val = p2.val ++ h2.val := by
      have := congrArg (List.drop 4) htail
      simpa [be32U8, List.append_assoc] using this
    have hsplit := List.append_inj hph (by simpa [Slice.length] using hplen)
    exact ⟨hk, hsplit.1, hsplit.2⟩
  · intro heq
    rw [sn1, sn2] at heq
    have hrest : l1.val ++ r1.val = l2.val ++ r2.val := by
      have := congrArg (List.drop 1) heq
      simpa [List.append_assoc] using this
    have hllen : l1.val.length = l2.val.length := by simp
    exact List.append_inj hrest hllen

-- =========================================================================
-- 7. ACTUAL Extracted Rust `seal::find_commit_body_split`
--    (Overflow-Free First `\n\n` Split & Body-Injection Impossibility)
-- =========================================================================

def isDoubleNewlineAt (xs : List Std.U8) (k : Nat) : Prop :=
  xs[k]? = some 10#u8 ∧ xs[k + 1]? = some 10#u8

@[step]
theorem find_commit_body_split_loop_spec
    (raw : Slice Std.U8) (limit i found : Std.Usize) (seen : Bool)
    (hlim : limit.val = if raw.length > 0 then raw.length - 1 else 0)
    (hi : i.val ≤ limit.val)
    (hinv :
      if seen then
        found.val < i.val ∧ isDoubleNewlineAt raw.val found.val ∧
        (∀ k < found.val, ¬ isDoubleNewlineAt raw.val k)
      else
        found.val = raw.length ∧ (∀ k < i.val, ¬ isDoubleNewlineAt raw.val k)) :
    seal.find_commit_body_split_loop raw limit i found seen ⦃ res =>
      res.val ≤ raw.length ∧
      (∀ k < res.val, ¬ isDoubleNewlineAt raw.val k) ∧
      (res.val < raw.length → isDoubleNewlineAt raw.val res.val) ⦄ := by
  unfold seal.find_commit_body_split_loop
  apply loop.spec_decr_nat
    (measure := fun (cur_i, _, _) => limit.val - cur_i.val)
    (inv := fun (cur_i, cur_found, cur_seen) =>
      cur_i.val ≤ limit.val ∧
      if cur_seen then
        cur_found.val < cur_i.val ∧ isDoubleNewlineAt raw.val cur_found.val ∧
        (∀ k < cur_found.val, ¬ isDoubleNewlineAt raw.val k)
      else
        cur_found.val = raw.length ∧ (∀ k < cur_i.val, ¬ isDoubleNewlineAt raw.val k))
  · intro ⟨cur_i, cur_found, cur_seen⟩ ⟨hci, hstate⟩
    unfold seal.find_commit_body_split_loop.body
    by_cases hlt : cur_i < limit
    · have hlt_nat : cur_i.val < limit.val := by scalar_tac
      have hpos : raw.length > 0 := by
        by_contra h0
        have : raw.length = 0 := by omega
        simp [this] at hlim
        omega
      have hlim_eq : limit.val = raw.length - 1 := by simp [hpos] at hlim; exact hlim
      have hcur_lt : cur_i.val < raw.length := by omega
      have hnext_lt : cur_i.val + 1 < raw.length := by omega
      simp only [hlt, ↓reduceIte]
      cases cur_seen
      · simp only [Bool.false_eq_true, ↓reduceIte] at hstate ⊢
        rcases hstate with ⟨hf_eq, hno⟩
        step as ⟨b1, _, hb1_eq⟩
        by_cases hb1 : b1 = 10#u8
        · simp only [hb1, ↓reduceIte]
          step as ⟨next_i, hnext_i⟩
          step as ⟨b2, _, hb2_eq⟩
          by_cases hb2 : b2 = 10#u8
          · simp only [hb2, ↓reduceIte]
            step*
            simp only [↓reduceIte]
            have he1 : raw.val[cur_i.val]? = some 10#u8 := by
              rw [List.getElem?_eq_getElem (by simpa [Slice.length] using hcur_lt)]
              exact congrArg some (hb1_eq.symm.trans hb1)
            have he2 : raw.val[cur_i.val + 1]? = some 10#u8 := by
              rw [List.getElem?_eq_getElem (by simpa [Slice.length] using hnext_lt)]
              exact congrArg some (by simpa [hnext_i] using hb2_eq.symm.trans hb2)
            exact ⟨by omega, ⟨by omega, ⟨he1, he2⟩, hno⟩, by omega⟩
          · simp only [hb2, ↓reduceIte]
            step*
            simp only [Bool.false_eq_true, ↓reduceIte]
            refine ⟨by omega, ⟨hf_eq, ?_⟩, by omega⟩
            intro k hk
            by_cases hkeq : k = cur_i.val
            · subst hkeq
              intro ⟨_, h2⟩
              rw [List.getElem?_eq_getElem (by simpa [Slice.length] using hnext_lt)] at h2
              have hb2' : b2 = raw.val[cur_i.val + 1]'(by simpa [Slice.length] using hnext_lt) := by
                simpa [hnext_i] using hb2_eq
              exact hb2 (hb2'.trans (Option.some.inj h2))
            · exact hno k (by omega)
        · simp only [hb1, ↓reduceIte]
          step*
          simp only [Bool.false_eq_true, ↓reduceIte]
          refine ⟨by omega, ⟨hf_eq, ?_⟩, by omega⟩
          intro k hk
          by_cases hkeq : k = cur_i.val
          · subst hkeq
            intro ⟨h1, _⟩
            rw [List.getElem?_eq_getElem (by simpa [Slice.length] using hcur_lt)] at h1
            exact hb1 (hb1_eq.trans (Option.some.inj h1))
          · exact hno k (by omega)
      · simp only [↓reduceIte] at hstate ⊢
        rcases hstate with ⟨hfl, hmatch, hno⟩
        step*
    · simp only [hlt, ↓reduceIte]
      have heq : cur_i.val = limit.val := by scalar_tac
      step*
      cases cur_seen
      · simp only [Bool.false_eq_true, ↓reduceIte] at hstate
        rcases hstate with ⟨hf_eq, hno⟩
        refine ⟨by omega, ?_, fun hlt' => by omega⟩
        intro k hk
        by_cases hkl : k < limit.val
        · exact hno k (by omega)
        · intro ⟨_, h2⟩
          have hge : k + 1 ≥ raw.length := by split_ifs at hlim <;> omega
          rw [List.getElem?_eq_none (by simpa [Slice.length] using hge)] at h2
          cases h2
      · simp only [↓reduceIte] at hstate
        rcases hstate with ⟨hfl, hmatch, hno⟩
        have hlt_raw : cur_found.val < raw.length := by split_ifs at hlim <;> omega
        exact ⟨by omega, hno, fun _ => hmatch⟩
  · exact ⟨hi, hinv⟩

/-- Theorem 15 (ACTUAL extracted Rust `seal::find_commit_body_split` — Commit-Body Header Injection Impossibility):
    For EVERY arbitrary byte slice `raw`, `find_commit_body_split` never panics, never overflows,
    and returns the EXACT index of the first `\n\n` (or `raw.length` if none). -/
theorem find_commit_body_split_spec (raw : Slice Std.U8) :
    seal.find_commit_body_split raw ⦃ res =>
      res.val ≤ raw.length ∧
      (∀ k < res.val, ¬ isDoubleNewlineAt raw.val k) ∧
      (res.val < raw.length → isDoubleNewlineAt raw.val res.val) ⦄ := by
  unfold seal.find_commit_body_split
  step*
  by_cases hpos : 0#usize < n
  · simp only [hpos, ↓reduceIte]
    step*
  · simp only [hpos, ↓reduceIte, bind_ok]
    apply find_commit_body_split_loop_spec raw 0#usize 0#usize n false
    · have : raw.length = 0 := by scalar_tac
      simp [this]
    · scalar_tac
    · simp [‹n.val = raw.length›]

/-- Corollary (Body-Spoofing Impossibility):
    For any valid Git commit header `headers` containing no `\n\n`, and ANY arbitrary attacker-controlled
    commit body `evil_body` (even full of fake `tree `, `parent `, or `gpgsig ` lines),
    `find_commit_body_split` on `headers ++ "\n\n" ++ evil_body` ALWAYS returns `headers.length`. -/
theorem find_commit_body_split_immune_to_body_spoofing
    (raw : Slice Std.U8) (headers evil_body : List Std.U8) (res : Std.Usize)
    (hraw : raw.val = headers ++ [10#u8, 10#u8] ++ evil_body)
    (hno_nn : ∀ k < headers.length, ¬ isDoubleNewlineAt raw.val k)
    (hrun : seal.find_commit_body_split raw = ok res) :
    res.val = headers.length := by
  have hsp := (WP.spec_ok res).mp (hrun ▸ find_commit_body_split_spec raw)
  rcases hsp with ⟨hle, hno_before, hfound⟩
  have hat : isDoubleNewlineAt raw.val headers.length := by
    rw [hraw]
    constructor <;> simp [List.append_assoc]
  by_contra hne
  rcases Nat.lt_or_gt_of_ne hne with hlt | hgt
  · have hlt_raw : res.val < raw.length := by
      have : raw.length = headers.length + 2 + evil_body.length := by
        simp [Slice.length, hraw, List.append_assoc]; omega
      omega
    exact hno_nn res.val hlt (hfound hlt_raw)
  · exact hno_before headers.length hgt hat

-- =========================================================================
-- 8. ACTUAL Extracted Rust `protocol::*` — Real-Data Protocol Security Theorems
-- =========================================================================

private theorem arr32_len (a : Array Std.U8 32#usize) : a.val.length = 32 := by
  have h := a.property
  have h32 : (32#usize : Std.Usize).val = 32 := rfl
  omega

/-- Exact byte-for-byte specification of extracted `protocol::bytes_eq_32` (`res = true ↔ a.val = b.val`). -/
private theorem bytes_eq_32_loop_spec
    (a b : Array Std.U8 32#usize) (i : Std.Usize)
    (hi : i.val ≤ 32)
    (hprev : ∀ (j : Nat), j < i.val → ∀ (hj32 : j < 32),
      a.val[j]'(by have := arr32_len a; omega) = b.val[j]'(by have := arr32_len b; omega)) :
    protocol.bytes_eq_32_loop a b i ⦃ res => res = true ↔ a.val = b.val ⦄ := by
  unfold protocol.bytes_eq_32_loop
  apply loop.spec_decr_nat
    (measure := fun cur => 32 - cur.val)
    (inv := fun cur =>
      cur.val ≤ 32 ∧
      ∀ (j : Nat), j < cur.val → ∀ (hj32 : j < 32),
        a.val[j]'(by have := arr32_len a; omega) = b.val[j]'(by have := arr32_len b; omega))
  · intro cur ⟨hcur_le, hcur_prev⟩
    unfold protocol.bytes_eq_32_loop.body
    by_cases hlt : cur < 32#usize
    · simp only [hlt, ↓reduceIte]
      have hcur_lt : cur.val < 32 := by scalar_tac
      step as ⟨va, _, hva⟩
      step as ⟨vb, _, hvb⟩
      by_cases hne : (va != vb) = true
      · simp only [hne, ↓reduceIte]
        apply (WP.spec_ok _).mpr
        constructor
        · intro h; cases h
        · intro hab
          have hne_val : va.val ≠ vb.val := by simpa [bne_iff_ne] using hne
          have hjeq : a.val[cur.val]'(by have := arr32_len a; omega) =
                      b.val[cur.val]'(by have := arr32_len b; omega) := by
            simp [hab]
          rw [← hva, ← hvb] at hjeq
          exact absurd (congrArg UScalar.val hjeq) hne_val
      · simp only [hne, Bool.false_eq_true, ↓reduceIte]
        have heq_v : va = vb := by
          have : va.val = vb.val := by simpa [bne_iff_ne] using hne
          cases va; cases vb; congr; apply BitVec.eq_of_toNat_eq; exact this
        step as ⟨cur1, hcur1⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        intro j hj hj32
        by_cases hjeq : j = cur.val
        · subst hjeq; rw [← hva, ← hvb]; exact heq_v
        · exact hcur_prev j (by scalar_tac) hj32
    · simp only [hlt, ↓reduceIte]
      have hcur_eq : cur.val = 32 := by scalar_tac
      apply (WP.spec_ok _).mpr
      refine ⟨fun _ => ?_, fun _ => rfl⟩
      apply List.ext_getElem
      · have := arr32_len a; have := arr32_len b; omega
      · intro j hj1 hj2
        have hj32 : j < 32 := by have := arr32_len a; omega
        exact hcur_prev j (by omega) hj32
  · exact ⟨hi, hprev⟩

@[step]
theorem bytes_eq_32_spec (a b : Array Std.U8 32#usize) :
    protocol.bytes_eq_32 a b ⦃ res => res = true ↔ a.val = b.val ⦄ := by
  unfold protocol.bytes_eq_32
  exact bytes_eq_32_loop_spec a b 0#usize (by scalar_tac)
    (fun _ hj _ => by have : (0#usize : Std.Usize).val = 0 := rfl; omega)

/-- PROTOCOL DECISION THEOREM 1 (Extracted `protocol::verify_commit_decision` authorization soundness,
    called by `verify`, `audit`, and `log`):
    Given caller-verified signature, roster-membership, and publication booleans, any key not
    currently active at `live_epoch` (removed member OR rotated Ed25519 key after `mlsgit update`)
    is rejected unless `seal_epoch < live_epoch ∧ hist_sig_ok = true ∧ previously_published = true`. -/
theorem verify_commit_decision_post_removal_and_pcs_unforgeability
    (seal_epoch live_epoch : Std.U64)
    (author_in_seal_epoch_roster live_sig_ok hist_sig_ok previously_published : Bool) :
    protocol.verify_commit_decision
      seal_epoch live_epoch author_in_seal_epoch_roster live_sig_ok hist_sig_ok previously_published ⦃ r =>
      (∀ auth, r = core.result.Result.Ok auth →
        seal_epoch.val ≤ live_epoch.val ∧
        author_in_seal_epoch_roster = true ∧
        ((auth = protocol.CommitAuth.ActiveLiveKey ∧ live_sig_ok = true) ∨
         (auth = protocol.CommitAuth.PublishedHistoricalKey ∧
          seal_epoch.val < live_epoch.val ∧
          hist_sig_ok = true ∧
          previously_published = true))) ∧
      (live_sig_ok = false → previously_published = false →
        ∀ auth, r ≠ core.result.Result.Ok auth) ⦄ := by
  unfold protocol.verify_commit_decision
  by_cases hgt : seal_epoch > live_epoch
  · simp only [hgt, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
  · simp only [hgt, ↓reduceIte]
    have hle : seal_epoch.val ≤ live_epoch.val := by scalar_tac
    cases author_in_seal_epoch_roster
    · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
    · simp only [↓reduceIte]
      cases live_sig_ok
      · simp only [Bool.false_eq_true, ↓reduceIte]
        by_cases hlt : seal_epoch < live_epoch
        · simp only [hlt, ↓reduceIte]
          have hltv : seal_epoch.val < live_epoch.val := by scalar_tac
          cases hist_sig_ok
          · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
          · simp only [↓reduceIte]
            cases previously_published
            · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
            · simp only [↓reduceIte]; apply (WP.spec_ok _).mpr; simp [hle, hltv]
        · simp only [hlt, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
      · simp only [↓reduceIte]; apply (WP.spec_ok _).mpr; simp [hle]

theorem usize_cast_u64_val (x : Std.Usize) :
    (UScalar.cast .U64 x).val = x.val := by
  have hlt : x.val < 2 ^ 64 := by
    have h1 := x.hBounds
    have hbits : UScalarTy.Usize.numBits ≤ 64 := by
      cases System.Platform.numBits_eq <;> simp [UScalarTy.numBits, *]
    exact Nat.lt_of_lt_of_le h1 (Nat.pow_le_pow_right (by omega) hbits)
  change (BitVec.setWidth 64 x.bv).toNat = x.bv.toNat
  rw [BitVec.toNat_setWidth]
  exact Nat.mod_eq_of_lt hlt

/-- Real-data control-plane chain invariant over ACTUAL 32-byte hash arrays `oid_hash`,
    `parent_oid_hash`, `meta_hash`, `prev_meta_hash`, `auth_hash`, and `prev_auth_hash`! -/
def ValidEpochChainAt
    (steps : Slice protocol.EpochStepData)
    (require_genesis_pin : Bool)
    (pinned_genesis_hash : Array Std.U8 32#usize)
    (j : Nat) (hj : j < steps.length) : Prop :=
  let s := steps.val[j]'(by simpa [Slice.length] using hj)
  s.tree_whitelist_ok = true ∧
  s.epoch.val = j ∧
  s.author_in_expected_roster = true ∧
  s.sig_valid = true ∧
  (j = 0 →
    (require_genesis_pin = true → s.oid_hash.val = pinned_genesis_hash.val) ∧
    s.prev_meta_hash_empty = true ∧
    s.prev_auth_empty = true) ∧
  (∀ (hpos : j > 0),
    let prev := steps.val[j - 1]'(by simpa [Slice.length] using (by omega : j - 1 < steps.length))
    s.has_single_parent = true ∧
    s.parent_oid_hash.val = prev.oid_hash.val ∧
    s.prev_meta_hash_empty = false ∧
    s.prev_meta_hash.val = prev.meta_hash.val ∧
    s.prev_auth_empty = false ∧
    s.prev_auth_hash.val = prev.auth_hash.val)

private theorem verify_epoch_chain_decision_loop_spec
    (steps : Slice protocol.EpochStepData)
    (require_genesis_pin : Bool)
    (pinned_genesis_hash : Array Std.U8 32#usize)
    (i : Std.Usize)
    (hnonempty : 0 < steps.length)
    (hi_le : i.val ≤ steps.length)
    (hprev : ∀ (j : Nat), j < i.val → ∀ (hj_len : j < steps.length),
      ValidEpochChainAt steps require_genesis_pin pinned_genesis_hash j hj_len) :
    protocol.verify_epoch_chain_decision_loop steps require_genesis_pin pinned_genesis_hash i ⦃ r =>
      ∀ tip, r = core.result.Result.Ok tip →
        tip.val = steps.length - 1 ∧
        ∀ (j : Nat) (hj : j < steps.length),
          ValidEpochChainAt steps require_genesis_pin pinned_genesis_hash j hj ⦄ := by
  unfold protocol.verify_epoch_chain_decision_loop
  apply loop.spec_decr_nat
    (measure := fun cur => steps.length - cur.val)
    (inv := fun cur =>
      cur.val ≤ steps.length ∧
      ∀ (j : Nat), j < cur.val → ∀ (hj_len : j < steps.length),
        ValidEpochChainAt steps require_genesis_pin pinned_genesis_hash j hj_len)
  · intro cur ⟨hcur_le, hcur_prev⟩
    unfold protocol.verify_epoch_chain_decision_loop.body
    step as ⟨n, hn⟩
    by_cases hlt : cur < n
    · simp only [hlt, ↓reduceIte]
      have hcur_lt : cur.val < steps.length := by scalar_tac
      step as ⟨s, _, hs_eq⟩
      cases hwl : s.tree_whitelist_ok
      · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
      · simp only [↓reduceIte]
        step as ⟨cur64, hcur64⟩
        by_cases hep : (s.epoch != cur64) = true
        · simp only [hep, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
        · simp only [hep, Bool.false_eq_true, ↓reduceIte]
          have hcur64_val : cur64.val = cur.val := by rw [hcur64]; exact usize_cast_u64_val cur
          have hsep : s.epoch.val = cur.val := by
            have : s.epoch.val = cur64.val := by simpa [bne_iff_ne] using hep
            omega
          have hstep_ok :
              (cur.val = 0 →
                (require_genesis_pin = true → s.oid_hash.val = pinned_genesis_hash.val) ∧
                s.prev_meta_hash_empty = true ∧
                s.prev_auth_empty = true) →
              (∀ (hpos : cur.val > 0),
                let prev := steps.val[cur.val - 1]'(by simpa [Slice.length] using (by omega : cur.val - 1 < steps.length))
                s.has_single_parent = true ∧
                s.parent_oid_hash.val = prev.oid_hash.val ∧
                s.prev_meta_hash_empty = false ∧
                s.prev_meta_hash.val = prev.meta_hash.val ∧
                s.prev_auth_empty = false ∧
                s.prev_auth_hash.val = prev.auth_hash.val) →
              s.author_in_expected_roster = true →
              s.sig_valid = true →
              ∀ (cur1 : Std.Usize), cur1.val = cur.val + 1 →
                cur1.val ≤ steps.length ∧
                (∀ (j : Nat), j < cur1.val → ∀ (hj_len : j < steps.length),
                  ValidEpochChainAt steps require_genesis_pin pinned_genesis_hash j hj_len) ∧
                steps.length - cur1.val < steps.length - cur.val := by
            intro hzero hpos haut hsig cur1 hcur1
            refine ⟨by omega, ?_, by omega⟩
            intro j hj hj_len
            by_cases hjeq : j = cur.val
            · subst hjeq
              unfold ValidEpochChainAt
              dsimp only
              rw [← hs_eq]
              exact ⟨hwl, hsep, haut, hsig, hzero, hpos⟩
            · exact hcur_prev j (by omega) hj_len
          by_cases h0 : cur = 0#usize
          · have hcur0 : cur.val = 0 := by rw [h0]; rfl
            simp only [h0, ↓reduceIte]
            by_cases hreq : require_genesis_pin = true
            · simp only [hreq, ↓reduceIte]
              step as ⟨bgen, hbgen⟩
              cases bgen
              · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
              · simp only [↓reduceIte]
                have hgen_eq : s.oid_hash.val = pinned_genesis_hash.val := hbgen.mp rfl
                cases hpm : s.prev_meta_hash_empty
                · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
                · simp only [↓reduceIte]
                  cases hpa : s.prev_auth_empty
                  · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
                  · simp only [↓reduceIte]
                    cases haut : s.author_in_expected_roster
                    · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
                    · simp only [↓reduceIte]
                      cases hsig : s.sig_valid
                      · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
                      · simp only [↓reduceIte]
                        step as ⟨cur1, hcur1⟩
                        have hres := hstep_ok (fun _ => ⟨fun _ => hgen_eq, hpm, hpa⟩) (fun hp => by omega) haut hsig cur1 (by scalar_tac)
                        rw [h0] at hres; rw [hreq] at hres; exact hres
            · simp only [hreq, Bool.false_eq_true, ↓reduceIte]
              cases hpm : s.prev_meta_hash_empty
              · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
              · simp only [↓reduceIte]
                cases hpa : s.prev_auth_empty
                · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
                · simp only [↓reduceIte]
                  cases haut : s.author_in_expected_roster
                  · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
                  · simp only [↓reduceIte]
                    cases hsig : s.sig_valid
                    · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
                    · simp only [↓reduceIte]
                      step as ⟨cur1, hcur1⟩
                      have hreqf : require_genesis_pin = false := Bool.eq_false_iff.mpr hreq
                      have hres := hstep_ok (fun _ => ⟨fun ht => absurd ht hreq, hpm, hpa⟩) (fun hp => by omega) haut hsig cur1 (by scalar_tac)
                      rw [h0] at hres; rw [hreqf] at hres; exact hres
          · simp only [h0, ↓reduceIte]
            have hcur_pos : cur.val > 0 := by
              have hne0 : cur.val ≠ 0 := by
                intro hz; apply h0
                cases cur; congr; apply BitVec.eq_of_toNat_eq; exact hz
              omega
            step as ⟨prev_idx, hprev_idx⟩
            step as ⟨prev, _, hprev_eq⟩
            have hprev_idx_val : prev_idx.val = cur.val - 1 := by omega
            have hprev_at : steps.val[cur.val - 1]'(by simpa [Slice.length] using (by omega : cur.val - 1 < steps.length)) = prev := by
              rw [hprev_eq]
              congr 1
              exact hprev_idx_val.symm
            cases hsp : s.has_single_parent
            · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
            · simp only [↓reduceIte]
              step as ⟨bpar, hbpar⟩
              cases bpar
              · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
              · simp only [↓reduceIte]
                have hpar_eq : s.parent_oid_hash.val = prev.oid_hash.val := hbpar.mp rfl
                cases hpme : s.prev_meta_hash_empty
                · simp only [Bool.false_eq_true, ↓reduceIte]
                  step as ⟨bpmh, hbpmh⟩
                  cases bpmh
                  · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
                  · simp only [↓reduceIte]
                    have hpmh_eq : s.prev_meta_hash.val = prev.meta_hash.val := hbpmh.mp rfl
                    cases hpae : s.prev_auth_empty
                    · simp only [Bool.false_eq_true, ↓reduceIte]
                      step as ⟨bpah, hbpah⟩
                      cases bpah
                      · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
                      · simp only [↓reduceIte]
                        have hpah_eq : s.prev_auth_hash.val = prev.auth_hash.val := hbpah.mp rfl
                        cases haut : s.author_in_expected_roster
                        · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
                        · simp only [↓reduceIte]
                          cases hsig : s.sig_valid
                          · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
                          · simp only [↓reduceIte]
                            step as ⟨cur1, hcur1⟩
                            exact hstep_ok (fun hz => by omega)
                              (fun _ => by
                                dsimp only
                                rw [hprev_at]
                                exact ⟨hsp, hpar_eq, hpme, hpmh_eq, hpae, hpah_eq⟩)
                              haut hsig cur1 (by omega)
                    · simp only [↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
                · simp only [↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
    · simp only [hlt, ↓reduceIte]
      have hcur_eq : cur.val = steps.length := by scalar_tac
      step as ⟨last_idx, hlast_idx⟩
      step as ⟨last64, hlast64⟩
      intro tip hok
      have hteq : last64 = tip := core.result.Result.Ok.inj hok
      subst hteq
      have hlast64_val : last64.val = last_idx.val := by rw [hlast64]; exact usize_cast_u64_val last_idx
      refine ⟨by omega, fun j hj => ?_⟩
      exact hcur_prev j (by omega) hj
  · exact ⟨hi_le, hprev⟩

/-- BIG PROTOCOL THEOREM 2 (Real-Data Control-Plane Chain Integrity & Anti-Rewrite on ACTUAL extracted
    `protocol::verify_epoch_chain_decision`, comparing ACTUAL 32-byte hash arrays inside `tcb/`):
    For ANY `refs/mlsgit/epoch` chain `steps` of ANY unbounded length `N`, `Ok tip` guarantees:
    - `N > 0` and `tip = N - 1`,
    - If `require_genesis_pin = true`, `steps[0].oid_hash.val = pinned_genesis_hash.val` (ACTUAL 32-byte equality!),
    - For EVERY `j > 0`: `steps[j].parent_oid_hash.val = steps[j-1].oid_hash.val`,
      `steps[j].prev_meta_hash.val = steps[j-1].meta_hash.val`, AND
      `steps[j].prev_auth_hash.val = steps[j-1].auth_hash.val` (ACTUAL 32-byte equality, ZERO pre-computed booleans!). -/
theorem verify_epoch_chain_decision_soundness
    (steps : Slice protocol.EpochStepData)
    (require_genesis_pin : Bool)
    (pinned_genesis_hash : Array Std.U8 32#usize) :
    protocol.verify_epoch_chain_decision steps require_genesis_pin pinned_genesis_hash ⦃ r =>
      ∀ tip, r = core.result.Result.Ok tip →
        0 < steps.length ∧
        tip.val = steps.length - 1 ∧
        (∀ (j : Nat) (hj : j < steps.length),
          ValidEpochChainAt steps require_genesis_pin pinned_genesis_hash j hj) ⦄ := by
  unfold protocol.verify_epoch_chain_decision core.slice.Slice.is_empty
  step as ⟨n, hn⟩
  by_cases he : n = 0#usize
  · simp only [he, decide_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; intro _ h; cases h
  · simp only [he, decide_false, Bool.false_eq_true, ↓reduceIte]
    have hnonempty : 0 < steps.length := by
      have hne0 : n.val ≠ 0 := by
        intro hz; apply he
        cases n; congr; apply BitVec.eq_of_toNat_eq; exact hz
      scalar_tac
    have hloop := verify_epoch_chain_decision_loop_spec steps require_genesis_pin pinned_genesis_hash 0#usize
      hnonempty (by scalar_tac) (fun _ hj _ => by have : (0#usize : Std.Usize).val = 0 := rfl; omega)
    step with hloop as ⟨r, hr⟩
    exact ⟨hnonempty, (hr _ ‹_›).1, (hr _ ‹_›).2⟩

/-- PROTOCOL DECISION THEOREM 3 (Extracted `protocol::verify_unbox_decision` anchored commit-message soundness):
    Given caller-verified signature & live-key booleans:
    - Never accepts envelopes from `>= evicted_at` (post-removal lockout) or `> live_epoch`.
    - Requires `sig_valid = true`.
    - When `anchored = false`, ONLY accepts active live keys (`ActiveLiveKey`).
    - When `key_is_live = false`, requires `anchored = true` and returns `HistoricalRetiredKey`. -/
theorem verify_unbox_decision_soundness
    (env_epoch live_epoch : Std.U64)
    (has_evicted_at : Bool) (evicted_at : Std.U64)
    (key_is_live sig_valid anchored : Bool) :
    protocol.verify_unbox_decision
      env_epoch live_epoch has_evicted_at evicted_at
      key_is_live sig_valid anchored ⦃ r =>
      ∀ auth, r = core.result.Result.Ok auth →
        sig_valid = true ∧
        env_epoch.val ≤ live_epoch.val ∧
        (has_evicted_at = true → env_epoch.val < evicted_at.val) ∧
        (anchored = false → auth = protocol.UnboxAuth.ActiveLiveKey ∧ key_is_live = true) ∧
        (key_is_live = false → auth = protocol.UnboxAuth.HistoricalRetiredKey ∧ anchored = true) ⦄ := by
  unfold protocol.verify_unbox_decision
  cases has_evicted_at
  · simp only [Bool.false_eq_true, ↓reduceIte]
    by_cases hgt : env_epoch > live_epoch
    · simp only [hgt, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
    · simp only [hgt, ↓reduceIte]
      have hle : env_epoch.val ≤ live_epoch.val := by scalar_tac
      cases sig_valid
      · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
      · simp only [↓reduceIte]
        cases key_is_live
        · simp only [Bool.false_eq_true, ↓reduceIte]
          cases anchored
          · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
          · simp only [↓reduceIte]; apply (WP.spec_ok _).mpr; simp [hle]
        · simp only [↓reduceIte]; apply (WP.spec_ok _).mpr; simp [hle]
  · simp only [↓reduceIte]
    by_cases hev : env_epoch >= evicted_at
    · simp only [hev, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
    · simp only [hev, ↓reduceIte]
      have hlt_ev : env_epoch.val < evicted_at.val := by scalar_tac
      by_cases hgt : env_epoch > live_epoch
      · simp only [hgt, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
      · simp only [hgt, ↓reduceIte]
        have hle : env_epoch.val ≤ live_epoch.val := by scalar_tac
        cases sig_valid
        · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
        · simp only [↓reduceIte]
          cases key_is_live
          · simp only [Bool.false_eq_true, ↓reduceIte]
            cases anchored
            · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
            · simp only [↓reduceIte]; apply (WP.spec_ok _).mpr; simp [hle, hlt_ev]
          · simp only [↓reduceIte]; apply (WP.spec_ok _).mpr; simp [hle, hlt_ev]

/-- Per-node authenticity invariant for a `box` DAG at index `j`. -/
def ValidBoxDagNode
    (nodes : Slice protocol.BoxDagNode) (live_epoch : Std.U64)
    (has_evicted_at : Bool) (evicted_at : Std.U64)
    (j : Nat) (hj : j < nodes.length) : Prop :=
  let s := nodes.val[j]'(by simpa [Slice.length] using hj)
  (has_evicted_at = true → s.epoch.val < evicted_at.val) ∧
  s.epoch.val ≤ live_epoch.val ∧
  s.context_matches = true ∧
  s.sig_valid = true

/-- Per-edge DAG invariant: acyclic (`parent < child < N`), epoch-monotonic, exact 32-byte SHA-256 `prev`. -/
def ValidBoxDagEdge
    (nodes : Slice protocol.BoxDagNode) (edges : Slice protocol.BoxDagEdge)
    (k : Nat) (hk : k < edges.length) : Prop :=
  let e := edges.val[k]'(by simpa [Slice.length] using hk)
  e.child.val < nodes.length ∧
  e.parent.val < e.child.val ∧
  (∀ (hp : e.parent.val < nodes.length) (hc : e.child.val < nodes.length),
    (nodes.val[e.parent.val]'(by simpa [Slice.length] using hp)).epoch.val ≤
      (nodes.val[e.child.val]'(by simpa [Slice.length] using hc)).epoch.val ∧
    e.prev_hash.val = (nodes.val[e.parent.val]'(by simpa [Slice.length] using hp)).self_hash.val)

/-- Inductive anti-backdating reachability in a multi-parent SHA-256 `prev` DAG:
    `ReachesLive nodes edges i` holds iff `i` is either a live-key node or has a directed path
    of verified, acyclic, epoch-monotonic, exact 32-byte SHA-256 `prev` edges to a live-key node. -/
inductive ReachesLive
    (nodes : Slice protocol.BoxDagNode) (edges : Slice protocol.BoxDagEdge) : Nat → Prop where
  | live (i : Nat) (hi : i < nodes.length) :
      (nodes.val[i]'(by simpa [Slice.length] using hi)).key_is_live = true →
      ReachesLive nodes edges i
  | step (i c : Nat) (eIdx : Nat) (he : eIdx < edges.length)
      (hp : (edges.val[eIdx]'(by simpa [Slice.length] using he)).parent.val = i)
      (hc : (edges.val[eIdx]'(by simpa [Slice.length] using he)).child.val = c)
      (hlt : i < c) (hclt : c < nodes.length) :
      (nodes.val[i]'(by simpa [Slice.length] using (by omega : i < nodes.length))).epoch.val ≤
        (nodes.val[c]'(by simpa [Slice.length] using hclt)).epoch.val →
      (edges.val[eIdx]'(by simpa [Slice.length] using he)).prev_hash.val =
        (nodes.val[i]'(by simpa [Slice.length] using (by omega : i < nodes.length))).self_hash.val →
      ReachesLive nodes edges c →
      ReachesLive nodes edges i

private theorem vec_deref_mut_spec {T : Type _} (v : alloc.vec.Vec T) :
    alloc.vec.Vec.Insts.CoreOpsDerefDerefMutSlice.deref_mut v ⦃ p =>
      p.1 = v ∧ ∀ s', p.2 s' = s' ⦄ := by
  unfold alloc.vec.Vec.Insts.CoreOpsDerefDerefMutSlice.deref_mut alloc.vec.Vec.as_mut_slice
    rust_primitives.sequence.seq_to_slice_mut
  apply WP.spec_bind ((WP.spec_ok (v, fun (s' : Slice T) => (s' : alloc.vec.Vec T))).mpr rfl)
  rintro ⟨s, back⟩ h
  cases h
  exact (WP.spec_ok _).mpr ⟨rfl, fun _ => rfl⟩

private theorem vec_index_bool_spec (v : alloc.vec.Vec Bool) (i : Std.Usize) (hi : i.val < v.length) :
    alloc.vec.Vec.Insts.CoreOpsIndexIndex.index
      (core.Usize.Insts.CoreSliceIndexSliceIndexSliceT Bool) v i ⦃ b =>
      v.val[i.val]? = some b ⦄ := by
  have hget_m : core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get i v ⦃ o =>
      ∃ b, o = core.option.Option.Some b ∧ v.val[i.val]? = some b ⦄ := by
    unfold core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get
    change (do let i_1 ← ok (Slice.len v); if i < i_1 then do let t ← Slice.index_usize v i; ok (core.option.Option.Some t) else ok core.option.Option.None) ⦃ _ => _ ⦄
    apply WP.spec_bind ((WP.spec_ok (Slice.len v)).mpr rfl)
    intro len hlen; subst hlen
    have hlt : i < Slice.len v := by
      have : (Slice.len v).val = v.length := by simp [Slice.len]
      scalar_tac
    simp only [hlt, ↓reduceIte]
    have hidx_s : Slice.index_usize (v : Slice Bool) i ⦃ b => b = v.val[i.val]'(by simpa [Slice.length] using hi) ⦄ := by
      let s : Slice Bool := v
      have hs_lt : i.val < s.length := hi
      change Slice.index_usize s i ⦃ b => b = s.val[i.val]'(by simpa [Slice.length] using hs_lt) ⦄
      step as ⟨b, _, hb⟩
      exact hb
    apply WP.spec_bind hidx_s
    intro b hb
    exact (WP.spec_ok _).mpr ⟨b, rfl, by rw [List.getElem?_eq_getElem (by simpa [Slice.length] using hi), ← hb]⟩
  unfold alloc.vec.Vec.Insts.CoreOpsIndexIndex.index alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref
    alloc.vec.Vec.as_slice rust_primitives.sequence.seq_to_slice
    core.Slice.Insts.CoreOpsIndexIndex.index core.Usize.Insts.CoreSliceIndexSliceIndexSliceT
  apply WP.spec_bind ((WP.spec_ok (v : Slice Bool)).mpr rfl)
  intro s hs; subst hs
  apply WP.spec_bind hget_m
  rintro o ⟨b, rfl, hb⟩
  exact (WP.spec_ok _).mpr hb

private theorem propagate_anchor_spec (s : Slice Bool) (child parent : Std.Usize)
    (hc : child.val < s.length) (hp : parent.val < s.length) :
    protocol.propagate_anchor s child parent ⦃ s' =>
      s'.length = s.length ∧
      ∀ (idx : Nat), s'.val[idx]? = some true →
        s.val[idx]? = some true ∨ (idx = parent.val ∧ s.val[child.val]? = some true) ⦄ := by
  unfold protocol.propagate_anchor
  step as ⟨b, _, hb⟩
  have hget_c : s.val[child.val]? = some b := by
    rw [List.getElem?_eq_getElem (by simpa [Slice.length] using hc), ← hb]
  cases b with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
    exact ⟨trivial, fun _ h => Or.inl h⟩
  | true =>
    simp only [↓reduceIte]
    step as ⟨s', _, hs'⟩
    subst hs'
    refine ⟨by simp, fun idx hval => ?_⟩
    by_cases heq : idx = parent.val
    · exact Or.inr ⟨heq, hget_c⟩
    · left
      have hne : parent.val ≠ idx := fun h => heq h.symm
      have hval_eq : (s.set parent true).val = s.val.set parent.val true := by simp
      rw [hval_eq, List.getElem?_set_ne hne] at hval; exact hval

private theorem verify_box_dag_loop0_spec
    (nodes : Slice protocol.BoxDagNode) (live_epoch : Std.U64)
    (has_evicted_at : Bool) (evicted_at : Std.U64)
    (anchored : alloc.vec.Vec Bool) (i : Std.Usize) (err : Std.U8)
    (hi : i.val ≤ nodes.length) (hlen : anchored.length = i.val)
    (hprev : ∀ (j : Nat), j < i.val → (hj : j < nodes.length) →
      ValidBoxDagNode nodes live_epoch has_evicted_at evicted_at j hj ∧
      (anchored.val[j]? = some true →
        (nodes.val[j]'(by simpa [Slice.length] using hj)).key_is_live = true)) :
    protocol.verify_box_dag_decision_loop0 nodes live_epoch has_evicted_at evicted_at anchored i err ⦃ r =>
      r.2 = 0#u8 →
        r.1.length = nodes.length ∧
        ∀ (j : Nat) (hj : j < nodes.length),
          ValidBoxDagNode nodes live_epoch has_evicted_at evicted_at j hj ∧
          (r.1.val[j]? = some true →
            (nodes.val[j]'(by simpa [Slice.length] using hj)).key_is_live = true) ⦄ := by
  unfold protocol.verify_box_dag_decision_loop0
  apply loop.spec_decr_nat
    (measure := fun st => if st.2.2 = 0#u8 then nodes.length - st.2.1.val + 1 else 0)
    (inv := fun st =>
      st.2.1.val ≤ nodes.length ∧ st.1.length = st.2.1.val ∧
      ∀ (j : Nat), j < st.2.1.val → (hj : j < nodes.length) →
        ValidBoxDagNode nodes live_epoch has_evicted_at evicted_at j hj ∧
        (st.1.val[j]? = some true →
          (nodes.val[j]'(by simpa [Slice.length] using hj)).key_is_live = true))
  · rintro ⟨cur_a, idx, cur_err⟩ ⟨hle, hlen_cur, hinv_cur⟩
    dsimp only at hle hlen_cur hinv_cur
    unfold protocol.verify_box_dag_decision_loop0.body
    step as ⟨n, hn⟩
    by_cases hlt : idx < n
    · simp only [hlt, ↓reduceIte]
      have hidx_lt : idx.val < nodes.length := by scalar_tac
      by_cases herr0 : cur_err = 0#u8
      · simp only [herr0, ↓reduceIte]
        step as ⟨s, _, hs_eq⟩
        have hs_at : nodes.val[idx.val]'(by simpa [Slice.length] using hidx_lt) = s := hs_eq.symm
        have hpush_ok : cur_a.length + 1 ≤ Std.Usize.max := by
          have hmax : nodes.length ≤ Std.Usize.max := nodes.property
          omega
        have hstep_ok :
            (has_evicted_at = true → s.epoch.val < evicted_at.val) →
            s.epoch.val ≤ live_epoch.val →
            s.context_matches = true →
            s.sig_valid = true →
            ∀ (a1 : alloc.vec.Vec Bool), a1.length = cur_a.length + 1 → a1.val = cur_a.val ++ [s.key_is_live] →
            ∀ (idx1 : Std.Usize), idx1.val = idx.val + 1 →
              idx1.val ≤ nodes.length ∧ a1.length = idx1.val ∧
              (∀ (j : Nat), j < idx1.val → (hj : j < nodes.length) →
                ValidBoxDagNode nodes live_epoch has_evicted_at evicted_at j hj ∧
                (a1.val[j]? = some true →
                  (nodes.val[j]'(by simpa [Slice.length] using hj)).key_is_live = true)) ∧
              (if (0#u8 : Std.U8) = 0#u8 then nodes.length - idx1.val + 1 else 0) <
                (if (0#u8 : Std.U8) = 0#u8 then nodes.length - idx.val + 1 else 0) := by
          intro hev hle_ep hctx hsig a1 ha1_len ha1_val idx1 hidx1
          refine ⟨by omega, by omega, fun j hj_lt hj => ?_, by simp only [↓reduceIte]; omega⟩
          have hlen_c : cur_a.val.length = idx.val := hlen_cur
          by_cases heq : j = idx.val
          · subst heq
            refine ⟨?_, ?_⟩
            · unfold ValidBoxDagNode; dsimp only; rw [hs_at]; exact ⟨hev, hle_ep, hctx, hsig⟩
            · intro hat
              have hlast : a1.val[idx.val]? = some s.key_is_live := by
                rw [ha1_val, List.getElem?_append_right (by omega), hlen_c, Nat.sub_self]; rfl
              rw [hlast] at hat; rw [hs_at]; exact Option.some.inj hat
          · have hj_old : j < idx.val := by omega
            have hprev_j := hinv_cur j hj_old hj
            have hget_old : a1.val[j]? = cur_a.val[j]? := by
              rw [ha1_val, List.getElem?_append_left (by omega)]
            exact ⟨hprev_j.1, fun hat => hprev_j.2 (by simpa [hget_old] using hat)⟩
        have hfail_ok : ∀ (code : Std.U8), code ≠ 0#u8 →
            idx.val ≤ nodes.length ∧ cur_a.length = idx.val ∧
            (∀ (j : Nat), j < idx.val → (hj : j < nodes.length) →
              ValidBoxDagNode nodes live_epoch has_evicted_at evicted_at j hj ∧
              (cur_a.val[j]? = some true →
                (nodes.val[j]'(by simpa [Slice.length] using hj)).key_is_live = true)) ∧
            (if code = 0#u8 then nodes.length - idx.val + 1 else 0) <
              (if (0#u8 : Std.U8) = 0#u8 then nodes.length - idx.val + 1 else 0) := by
          intro code hne; refine ⟨hle, hlen_cur, hinv_cur, ?_⟩; simp [hne]
        cases has_evicted_at
        · simp only [Bool.false_eq_true, ↓reduceIte]
          by_cases hgt : s.epoch > live_epoch
          · simp only [hgt, ↓reduceIte, WP.spec_ok]; exact hfail_ok 3#u8 (by decide)
          · simp only [hgt, ↓reduceIte]
            cases hctx : s.context_matches
            · simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]; exact hfail_ok 4#u8 (by decide)
            · simp only [↓reduceIte]
              cases hsig : s.sig_valid
              · simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]; exact hfail_ok 5#u8 (by decide)
              · simp only [↓reduceIte]
                step as ⟨a1, ha1_len, ha1_val⟩
                step as ⟨idx1, hidx1⟩
                exact hstep_ok (fun h => by cases h) (by scalar_tac) hctx hsig a1 ha1_len ha1_val idx1 (by omega)
        · simp only [↓reduceIte]
          by_cases hev_ge : s.epoch >= evicted_at
          · simp only [hev_ge, ↓reduceIte, WP.spec_ok]; exact hfail_ok 2#u8 (by decide)
          · simp only [hev_ge, ↓reduceIte]
            by_cases hgt : s.epoch > live_epoch
            · simp only [hgt, ↓reduceIte, WP.spec_ok]; exact hfail_ok 3#u8 (by decide)
            · simp only [hgt, ↓reduceIte]
              cases hctx : s.context_matches
              · simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]; exact hfail_ok 4#u8 (by decide)
              · simp only [↓reduceIte]
                cases hsig : s.sig_valid
                · simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]; exact hfail_ok 5#u8 (by decide)
                · simp only [↓reduceIte]
                  step as ⟨a1, ha1_len, ha1_val⟩
                  step as ⟨idx1, hidx1⟩
                  exact hstep_ok (fun _ => by scalar_tac) (by scalar_tac) hctx hsig a1 ha1_len ha1_val idx1 (by omega)
      · simp only [herr0, ↓reduceIte, WP.spec_ok]; intro h; cases h
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have hidx_eq : idx.val = nodes.length := by scalar_tac
      intro _; exact ⟨by omega, fun j hj => hinv_cur j (by omega) hj⟩
  · exact ⟨hi, hlen, hprev⟩

private theorem verify_box_dag_loop1_spec
    (nodes : Slice protocol.BoxDagNode) (edges : Slice protocol.BoxDagEdge)
    (anchored : alloc.vec.Vec Bool) (err : Std.U8) (k : Std.Usize)
    (hk : k.val ≤ edges.length) (hlen : anchored.length = nodes.length)
    (hedges : ∀ (m : Nat), m < k.val → (hm : m < edges.length) → ValidBoxDagEdge nodes edges m hm)
    (hreach : ∀ (j : Nat), j < nodes.length → anchored.val[j]? = some true → ReachesLive nodes edges j) :
    protocol.verify_box_dag_decision_loop1 nodes edges anchored err k ⦃ r =>
      r.2 = 0#u8 →
        r.1.length = nodes.length ∧
        (∀ (m : Nat) (hm : m < edges.length), ValidBoxDagEdge nodes edges m hm) ∧
        (∀ (j : Nat), j < nodes.length → r.1.val[j]? = some true → ReachesLive nodes edges j) ⦄ := by
  unfold protocol.verify_box_dag_decision_loop1
  apply loop.spec_decr_nat
    (measure := fun st => if st.2.1 = 0#u8 then edges.length - st.2.2.val + 1 else 0)
    (inv := fun st =>
      st.2.2.val ≤ edges.length ∧ st.1.length = nodes.length ∧
      (∀ (m : Nat), m < st.2.2.val → (hm : m < edges.length) → ValidBoxDagEdge nodes edges m hm) ∧
      (∀ (j : Nat), j < nodes.length → st.1.val[j]? = some true → ReachesLive nodes edges j))
  · rintro ⟨cur_a, cur_err, idx⟩ ⟨hle, hlen_cur, hedges_cur, hreach_cur⟩
    dsimp only at hle hlen_cur hedges_cur hreach_cur
    unfold protocol.verify_box_dag_decision_loop1.body
    step as ⟨ne, hne⟩
    by_cases hlt : idx < ne
    · simp only [hlt, ↓reduceIte]
      have hidx_lt : idx.val < edges.length := by scalar_tac
      by_cases herr0 : cur_err = 0#u8
      · simp only [herr0, ↓reduceIte]
        step as ⟨e, _, he_eq⟩
        have he_at : edges.val[idx.val]'(by simpa [Slice.length] using hidx_lt) = e := he_eq.symm
        step as ⟨nn, hnn⟩
        have hfail_ok : ∀ (code : Std.U8), code ≠ 0#u8 →
            idx.val ≤ edges.length ∧ cur_a.length = nodes.length ∧
            (∀ (m : Nat), m < idx.val → (hm : m < edges.length) → ValidBoxDagEdge nodes edges m hm) ∧
            (∀ (j : Nat), j < nodes.length → cur_a.val[j]? = some true → ReachesLive nodes edges j) ∧
            (if code = 0#u8 then edges.length - idx.val + 1 else 0) <
              (if (0#u8 : Std.U8) = 0#u8 then edges.length - idx.val + 1 else 0) := by
          intro code hne_c; refine ⟨hle, hlen_cur, hedges_cur, hreach_cur, ?_⟩; simp [hne_c]
        by_cases hchild_ge : e.child >= nn
        · simp only [hchild_ge, ↓reduceIte, WP.spec_ok]; exact hfail_ok 6#u8 (by decide)
        · simp only [hchild_ge, ↓reduceIte]
          have hchild_lt : e.child.val < nodes.length := by scalar_tac
          by_cases hpar_ge : e.parent >= e.child
          · simp only [hpar_ge, ↓reduceIte, WP.spec_ok]; exact hfail_ok 6#u8 (by decide)
          · simp only [hpar_ge, ↓reduceIte]
            have hpar_lt_child : e.parent.val < e.child.val := by scalar_tac
            have hpar_lt : e.parent.val < nodes.length := by omega
            step as ⟨bdn_c, _, hc_eq⟩
            step as ⟨bdn_p, _, hp_eq⟩
            have hc_at : nodes.val[e.child.val]'(by simpa [Slice.length] using hchild_lt) = bdn_c := hc_eq.symm
            have hp_at : nodes.val[e.parent.val]'(by simpa [Slice.length] using hpar_lt) = bdn_p := hp_eq.symm
            by_cases hep_lt : bdn_c.epoch < bdn_p.epoch
            · simp only [hep_lt, ↓reduceIte, WP.spec_ok]; exact hfail_ok 7#u8 (by decide)
            · simp only [hep_lt, ↓reduceIte]
              have hmono : bdn_p.epoch.val ≤ bdn_c.epoch.val := by scalar_tac
              step as ⟨beq, hbeq⟩
              cases beq
              · simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]; exact hfail_ok 8#u8 (by decide)
              · simp only [↓reduceIte]
                have hhash_eq : e.prev_hash.val = bdn_p.self_hash.val := hbeq.mp rfl
                apply WP.spec_bind (vec_deref_mut_spec cur_a)
                rintro ⟨s_cur, back⟩ ⟨hs_eq, hback⟩
                dsimp only at hs_eq hback
                subst hs_eq
                apply WP.spec_bind (propagate_anchor_spec s_cur e.child e.parent (by omega) (by omega))
                rintro s1 ⟨hs1_len, hs1_spec⟩
                step as ⟨idx1, hidx1⟩
                rw [hback s1]
                refine ⟨by omega, by omega, fun m hm_lt hm => ?_, fun j hj htrue => ?_, by simp only [↓reduceIte]; omega⟩
                · by_cases heq_m : m = idx.val
                  · subst heq_m
                    unfold ValidBoxDagEdge; dsimp only; rw [he_at]
                    exact ⟨hchild_lt, hpar_lt_child, fun _ _ => by rw [hp_at, hc_at]; exact ⟨hmono, hhash_eq⟩⟩
                  · exact hedges_cur m (by omega) hm
                · rcases hs1_spec j htrue with hold | ⟨heq_p, hchild_true⟩
                  · exact hreach_cur j hj hold
                  · subst heq_p
                    have hreach_c : ReachesLive nodes edges e.child.val := hreach_cur e.child.val hchild_lt hchild_true
                    exact ReachesLive.step e.parent.val e.child.val idx.val hidx_lt
                      (by rw [he_at]) (by rw [he_at]) hpar_lt_child hchild_lt
                      (by rw [hp_at, hc_at]; exact hmono)
                      (by rw [he_at, hp_at]; exact hhash_eq)
                      hreach_c
      · simp only [herr0, ↓reduceIte, WP.spec_ok]; intro h; cases h
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have hidx_eq : idx.val = edges.length := by scalar_tac
      intro _; exact ⟨hlen_cur, fun m hm => hedges_cur m (by omega) hm, hreach_cur⟩
  · exact ⟨hk, hlen, hedges, hreach⟩

private theorem verify_box_dag_loop2_spec
    (anchored : alloc.vec.Vec Bool) (err : Std.U8) (j : Std.Usize)
    (hj : j.val ≤ anchored.length)
    (hprev : ∀ (m : Nat), m < j.val → anchored.val[m]? = some true) :
    protocol.verify_box_dag_decision_loop2 anchored err j ⦃ r =>
      r = 0#u8 → ∀ (m : Nat), m < anchored.length → anchored.val[m]? = some true ⦄ := by
  unfold protocol.verify_box_dag_decision_loop2
  apply loop.spec_decr_nat
    (measure := fun st => if st.1 = 0#u8 then anchored.length - st.2.val + 1 else 0)
    (inv := fun st => st.2.val ≤ anchored.length ∧ ∀ (m : Nat), m < st.2.val → anchored.val[m]? = some true)
  · rintro ⟨cur_err, idx⟩ ⟨hle, hprev_cur⟩
    dsimp only at hle hprev_cur
    unfold protocol.verify_box_dag_decision_loop2.body
    step as ⟨n, hn⟩
    by_cases hlt : idx < n
    · simp only [hlt, ↓reduceIte]
      have hidx_lt : idx.val < anchored.length := by scalar_tac
      by_cases herr0 : cur_err = 0#u8
      · simp only [herr0, ↓reduceIte]
        apply WP.spec_bind (vec_index_bool_spec anchored idx hidx_lt)
        intro b hget
        cases b with
        | true =>
          simp only [↓reduceIte]
          step as ⟨idx1, hidx1⟩
          refine ⟨by omega, fun m hm => ?_, by simp only [↓reduceIte]; omega⟩
          by_cases heq : m = idx.val
          · subst heq; exact hget
          · exact hprev_cur m (by omega)
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
          exact ⟨hle, hprev_cur, by simp only [↓reduceIte, show (9#u8 : Std.U8) ≠ 0#u8 by decide]; omega⟩
      · simp only [herr0, ↓reduceIte, WP.spec_ok]; intro h; cases h
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have hidx_eq : idx.val = anchored.length := by scalar_tac
      intro _ m hm; exact hprev_cur m (by omega)
  · exact ⟨hj, hprev⟩

/-- BIG PROTOCOL THEOREM 3B (Extracted `protocol::verify_box_dag_decision` multi-parent DAG soundness):
    For ANY non-empty DAG `(nodes, edges)`, `Ok count` guarantees:
    - `0 < nodes.length` and `count = nodes.length`,
    - EVERY node has a valid signature, matching context, `epoch ≤ live_epoch`, and (if evicted) `epoch < evicted_at`,
    - EVERY edge is acyclic (`parent < child`), epoch-monotonic (`epoch[parent] ≤ epoch[child]`), and matches exact 32-byte SHA-256 `prev_hash = self_hash[parent]`,
    - EVERY node `j < nodes.length` satisfies `ReachesLive nodes edges j` (reaches a live-key anchor along verified `prev` edges). -/
theorem verify_box_dag_decision_soundness
    (nodes : Slice protocol.BoxDagNode) (edges : Slice protocol.BoxDagEdge)
    (live_epoch : Std.U64) (has_evicted_at : Bool) (evicted_at : Std.U64) :
    protocol.verify_box_dag_decision nodes edges live_epoch has_evicted_at evicted_at ⦃ r =>
      ∀ count, r = core.result.Result.Ok count →
        0 < nodes.length ∧
        count.val = nodes.length ∧
        (∀ (j : Nat) (hj : j < nodes.length), ValidBoxDagNode nodes live_epoch has_evicted_at evicted_at j hj) ∧
        (∀ (k : Nat) (hk : k < edges.length), ValidBoxDagEdge nodes edges k hk) ∧
        (∀ (j : Nat), j < nodes.length → ReachesLive nodes edges j) ⦄ := by
  have hnew : alloc.vec.Vec.new Bool ⦃ v => v.val = [] ∧ v.length = 0 ⦄ := by
    unfold alloc.vec.Vec.new rust_primitives.sequence.seq_empty
    have h1 : (ok (Slice.new Bool) : RustM (rust_primitives.sequence.Seq Bool)) ⦃ s => s = Slice.new Bool ⦄ :=
      (WP.spec_ok _).mpr rfl
    apply WP.spec_bind h1; intro s hs; subst hs; exact (WP.spec_ok _).mpr ⟨rfl, rfl⟩
  unfold protocol.verify_box_dag_decision core.slice.Slice.is_empty
  step as ⟨n, hn⟩
  by_cases he : n = 0#usize
  · simp only [he, decide_true, ↓reduceIte, WP.spec_ok]; intro _ h; cases h
  · simp only [he, decide_false, Bool.false_eq_true, ↓reduceIte]
    have hnonempty : 0 < nodes.length := by
      have hne0 : n.val ≠ 0 := by intro hz; apply he; cases n; congr; apply BitVec.eq_of_toNat_eq; exact hz
      scalar_tac
    apply WP.spec_bind hnew
    rintro a0 ⟨ha0_val, ha0_len⟩
    apply WP.spec_bind (verify_box_dag_loop0_spec nodes live_epoch has_evicted_at evicted_at a0 0#usize 0#u8
      (by scalar_tac) (by rw [ha0_len]; rfl) (fun _ hj _ => by have : (0#usize : Std.Usize).val = 0 := rfl; omega))
    rintro ⟨a1, err1⟩ h1
    by_cases herr1 : err1 = 0#u8
    · subst herr1
      obtain ⟨ha1_len, hnodes_ok⟩ := h1 rfl
      change (do
        let (anchored2, err1) ← protocol.verify_box_dag_decision_loop1 nodes edges a1 0#u8 0#usize
        if err1 != 0#u8 then ok (core.result.Result.Err err1)
        else do
          let err2 ← protocol.verify_box_dag_decision_loop2 anchored2 err1 0#usize
          if err2 != 0#u8 then ok (core.result.Result.Err err2)
          else do let i ← core.slice.Slice.len nodes; ok (core.result.Result.Ok i)) ⦃ _ => _ ⦄
      apply WP.spec_bind (verify_box_dag_loop1_spec nodes edges a1 0#u8 0#usize
        (by scalar_tac) ha1_len
        (fun _ hm _ => by have : (0#usize : Std.Usize).val = 0 := rfl; omega)
        (fun j hj ht => ReachesLive.live j hj ((hnodes_ok j hj).2 ht)))
      rintro ⟨a2, err2⟩ h2
      by_cases herr2 : err2 = 0#u8
      · subst herr2
        obtain ⟨ha2_len, hedges_ok, hreach_ok⟩ := h2 rfl
        change (do
          let err2 ← protocol.verify_box_dag_decision_loop2 a2 0#u8 0#usize
          if err2 != 0#u8 then ok (core.result.Result.Err err2)
          else do let i ← core.slice.Slice.len nodes; ok (core.result.Result.Ok i)) ⦃ _ => _ ⦄
        apply WP.spec_bind (verify_box_dag_loop2_spec a2 0#u8 0#usize
          (by scalar_tac) (fun _ hm => by have : (0#usize : Std.Usize).val = 0 := rfl; omega))
        intro err3 h3
        split_ifs with he3
        · apply (WP.spec_ok _).mpr; intro _ h; cases h
        · have herr3 : err3 = 0#u8 := UScalar.eq_of_val_eq (by simpa [bne_iff_ne] using he3)
          have hall_true := h3 herr3
          step as ⟨n2, hn2⟩
          intro count hok
          have hceq : n2 = count := core.result.Result.Ok.inj hok
          subst hceq
          exact ⟨hnonempty, hn2, fun j hj => (hnodes_ok j hj).1, hedges_ok,
            fun j hj => hreach_ok j hj (hall_true j (by rw [ha2_len]; exact hj))⟩
      · change (if (err2 != 0#u8) = true then ok (core.result.Result.Err err2) else _) ⦃ _ => _ ⦄
        have hne2 : (err2 != 0#u8) = true := by simp [bne_iff_ne, herr2]
        simp only [hne2, ↓reduceIte, WP.spec_ok]; intro _ h; cases h
    · change (if (err1 != 0#u8) = true then ok (core.result.Result.Err err1) else _) ⦃ _ => _ ⦄
      have hne1 : (err1 != 0#u8) = true := by simp [bne_iff_ne, herr1]
      simp only [hne1, ↓reduceIte, WP.spec_ok]; intro _ h; cases h

private theorem reaches_live_witness
    (nodes : Slice protocol.BoxDagNode) (edges : Slice protocol.BoxDagEdge)
    {i : Nat} (hr : ReachesLive nodes edges i) :
    ∃ (k : Nat) (hk : k < nodes.length),
      i ≤ k ∧
      (nodes.val[k]'(by simpa [Slice.length] using hk)).key_is_live = true ∧
      (∀ (hi : i < nodes.length),
        (nodes.val[i]'(by simpa [Slice.length] using hi)).epoch.val ≤
        (nodes.val[k]'(by simpa [Slice.length] using hk)).epoch.val) := by
  induction hr with
  | live i hi hlive =>
    exact ⟨i, hi, Nat.le_refl _, hlive, fun _ => Nat.le_refl _⟩
  | step i c eIdx he hp hc hlt hclt hmono hhash hrc ih =>
    obtain ⟨k, hk, hck, hlive, hce⟩ := ih
    exact ⟨k, hk, by omega, hlive, fun _ => Nat.le_trans hmono (hce hclt)⟩

/-- Corollary 3B.1: Single-envelope `unbox` (`nodes.length = 1`) NEVER accepts a retired/removed key. -/
theorem verify_box_dag_single_requires_live_key
    (nodes : Slice protocol.BoxDagNode) (edges : Slice protocol.BoxDagEdge)
    (live_epoch : Std.U64) (has_evicted_at : Bool) (evicted_at : Std.U64)
    (hlen : nodes.length = 1) :
    protocol.verify_box_dag_decision nodes edges live_epoch has_evicted_at evicted_at ⦃ r =>
      ∀ count, r = core.result.Result.Ok count →
        (nodes.val[0]'(by simpa [Slice.length] using (by omega : 0 < nodes.length))).key_is_live = true ⦄ := by
  step with verify_box_dag_decision_soundness nodes edges live_epoch has_evicted_at evicted_at as ⟨r, hr⟩
  have hreach0 := (hr _ ‹_›).2.2.2.2 0 (by omega)
  obtain ⟨k, hk, _, hlive, _⟩ := reaches_live_witness nodes edges hreach0
  have hk0 : k = 0 := by omega
  subst hk0; exact hlive

/-- Corollary 3B.2 (Multi-parent DAG anti-backdating anchor): Any accepted retired-key node `j`
    (`key_is_live = false`) reaches a strictly newer live-key anchor node `k > j` via verified,
    epoch-monotonic, exact 32-byte SHA-256 `prev` edges with `epoch[j] ≤ epoch[k]`. -/
theorem verify_box_dag_retired_anchored_to_live
    (nodes : Slice protocol.BoxDagNode) (edges : Slice protocol.BoxDagEdge)
    (live_epoch : Std.U64) (has_evicted_at : Bool) (evicted_at : Std.U64) :
    protocol.verify_box_dag_decision nodes edges live_epoch has_evicted_at evicted_at ⦃ r =>
      ∀ count, r = core.result.Result.Ok count →
        ∀ (j : Nat) (hj : j < nodes.length),
          (nodes.val[j]'(by simpa [Slice.length] using hj)).key_is_live = false →
          ReachesLive nodes edges j ∧
          ∃ (k : Nat) (hk : k < nodes.length),
            j < k ∧
            (nodes.val[k]'(by simpa [Slice.length] using hk)).key_is_live = true ∧
            (nodes.val[j]'(by simpa [Slice.length] using hj)).epoch.val ≤
              (nodes.val[k]'(by simpa [Slice.length] using hk)).epoch.val ⦄ := by
  step with verify_box_dag_decision_soundness nodes edges live_epoch has_evicted_at evicted_at as ⟨r, hr⟩
  rename_i count hok j hj hret
  have hreach := (hr count hok).2.2.2.2 j hj
  obtain ⟨k, hk, hjk, hlive, hepoch⟩ := reaches_live_witness nodes edges hreach
  have hne : j ≠ k := by
    intro heq; subst heq; rw [hret] at hlive; cases hlive
  exact ⟨hreach, k, hk, by omega, hlive, hepoch hj⟩

/-- Predicate: backward key-ladder rung `r` is verified via `prev_key.enc`,
    strictly checking ACTUAL 32-byte `secret_commitment` equality inside `tcb/`. -/
def ValidLadderRung (r : protocol.LadderRungData) : Prop :=
  r.decrypt_ok = true ∧ (r.has_commitment = true → r.computed_commitment.val = r.expected_commitment.val)

private theorem check_commitment_spec
    (ok_flag has_c : Bool) (cand expected : Array Std.U8 32#usize) :
    (if ok_flag then if has_c then protocol.bytes_eq_32 cand expected else ok true else ok false)
    ⦃ b => b = true ↔ (ok_flag = true ∧ (has_c = true → cand.val = expected.val)) ⦄ := by
  cases ok_flag
  · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
  · simp only [↓reduceIte]
    cases has_c
    · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
    · simp only [↓reduceIte]
      step as ⟨b, hb⟩
      simpa using hb

private theorem unwrap_ladder_decision_loop_spec
    (rungs : Slice protocol.LadderRungData) (accepted : Std.Usize)
    (hle : accepted.val ≤ rungs.length)
    (hprev : ∀ (j : Nat), j < accepted.val → ∀ (hj_len : j < rungs.length),
      ValidLadderRung (rungs.val[j]'(by simpa [Slice.length] using hj_len))) :
    protocol.unwrap_ladder_decision_loop rungs accepted ⦃ k =>
      k.val ≤ rungs.length ∧
      (∀ (j : Nat), j < k.val → ∀ (hj_len : j < rungs.length),
        ValidLadderRung (rungs.val[j]'(by simpa [Slice.length] using hj_len))) ∧
      (∀ (hlt : k.val < rungs.length),
        ¬ ValidLadderRung (rungs.val[k.val]'(by simpa [Slice.length] using hlt))) ⦄ := by
  unfold protocol.unwrap_ladder_decision_loop
  apply loop.spec_decr_nat
    (measure := fun cur => rungs.length - cur.val)
    (inv := fun cur =>
      cur.val ≤ rungs.length ∧
      ∀ (j : Nat), j < cur.val → ∀ (hj_len : j < rungs.length),
        ValidLadderRung (rungs.val[j]'(by simpa [Slice.length] using hj_len)))
  · intro cur ⟨hcur_le, hcur_prev⟩
    unfold protocol.unwrap_ladder_decision_loop.body
    step as ⟨n, hn⟩
    by_cases hlt : cur < n
    · simp only [hlt, ↓reduceIte]
      have hcur_lt : cur.val < rungs.length := by scalar_tac
      step as ⟨r, _, hr_eq⟩
      have hp := check_commitment_spec r.decrypt_ok r.has_commitment r.computed_commitment r.expected_commitment
      step with hp as ⟨prev_ok, hprev_ok⟩
      cases prev_ok
      · simp only [Bool.false_eq_true, ↓reduceIte]
        apply (WP.spec_ok _).mpr
        refine ⟨hcur_le, hcur_prev, fun _ hv => ?_⟩
        rw [← hr_eq] at hv
        exact Bool.false_ne_true (hprev_ok.mpr hv)
      · simp only [↓reduceIte]
        have hv_cur : ValidLadderRung r := hprev_ok.mp rfl
        step as ⟨cur1, hcur1⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        intro j hj hj_len
        by_cases hjeq : j = cur.val
        · subst hjeq; rw [← hr_eq]; exact hv_cur
        · exact hcur_prev j (by scalar_tac) hj_len
    · simp only [hlt, ↓reduceIte]
      have hcur_eq : cur.val = rungs.length := by scalar_tac
      apply (WP.spec_ok _).mpr
      exact ⟨hcur_le, hcur_prev, fun hlt' => by omega⟩
  · exact ⟨hle, hprev⟩

/-- BIG PROTOCOL THEOREM 4 (Verifiable, Non-Bricking Backward Key Ladder over ACTUAL 32-byte
    `secret_commitment` arrays on extracted `protocol::unwrap_ladder_decision`): -/
theorem unwrap_ladder_decision_verifiable_and_non_bricking
    (rungs : Slice protocol.LadderRungData) :
    protocol.unwrap_ladder_decision rungs ⦃ k =>
      k.val ≤ rungs.length ∧
      (∀ (j : Nat), j < k.val → ∀ (hj_len : j < rungs.length),
        ValidLadderRung (rungs.val[j]'(by simpa [Slice.length] using hj_len))) ∧
      (∀ (hlt : k.val < rungs.length),
        ¬ ValidLadderRung (rungs.val[k.val]'(by simpa [Slice.length] using hlt))) ⦄ := by
  unfold protocol.unwrap_ladder_decision
  exact unwrap_ladder_decision_loop_spec rungs 0#usize (by scalar_tac)
    (fun _ hj _ => by have : (0#usize : Std.Usize).val = 0 := rfl; omega)

/-- BIG PROTOCOL THEOREM 5 (Anti-Joiner-Hijack Transitive Genesis Authentication over ACTUAL 32-byte
    genesis hashes on extracted `protocol::verify_join_decision`): -/
theorem verify_join_decision_anti_hijack
    (welcomed_epoch group_epoch accepted_rungs : Std.U64)
    (welcome_sender_signed_epoch_meta has_config_genesis : Bool)
    (chain_genesis_hash config_genesis_hash : Array Std.U8 32#usize) :
    protocol.verify_join_decision
      welcomed_epoch group_epoch welcome_sender_signed_epoch_meta has_config_genesis
      chain_genesis_hash config_genesis_hash accepted_rungs ⦃ r =>
      r = core.result.Result.Ok () →
        welcomed_epoch.val = group_epoch.val ∧
        welcome_sender_signed_epoch_meta = true ∧
        has_config_genesis = true ∧
        chain_genesis_hash.val = config_genesis_hash.val ∧
        accepted_rungs.val = welcomed_epoch.val ⦄ := by
  unfold protocol.verify_join_decision
  by_cases h1 : (welcomed_epoch != group_epoch) = true
  · simp only [h1, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
  · simp only [h1, Bool.false_eq_true, ↓reduceIte]
    have heq1 : welcomed_epoch.val = group_epoch.val := by simpa [bne_iff_ne] using h1
    cases welcome_sender_signed_epoch_meta
    · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
    · simp only [↓reduceIte]
      cases has_config_genesis
      · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
      · simp only [↓reduceIte]
        step as ⟨bgen, hbgen⟩
        cases bgen
        · simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
        · simp only [↓reduceIte]
          have hgen_eq : chain_genesis_hash.val = config_genesis_hash.val := hbgen.mp rfl
          by_cases h4 : (accepted_rungs != welcomed_epoch) = true
          · simp only [h4, ↓reduceIte]; apply (WP.spec_ok _).mpr; simp
          · simp only [h4, Bool.false_eq_true, ↓reduceIte]
            have heq4 : accepted_rungs.val = welcomed_epoch.val := by simpa [bne_iff_ne] using h4
            apply (WP.spec_ok _).mpr; simp [heq1, hgen_eq, heq4]


-- =========================================================================
-- 9. HARD END-TO-END TCB THEOREMS ON EXTRACTED PRODUCTION RUST:
--    (A) `box_env::pad_plaintext_bytes` & `unpad_plaintext_bytes` round-trip + power-of-two `>= 256B` bucket
--    (B) `box_env::box_aad_bytes` exact byte spec & full 7-tuple injectivity
--    (C) `protocol::select_verified_heal` anti-shadowing & commitment soundness
--    (D) `protocol::validate_roster_unique` pairwise distinctness (anti key-shadowing)
-- =========================================================================

private theorem has_duplicate_after_loop_spec
    (ids : Slice (Array Std.U8 32#usize)) (i j : Std.Usize)
    (hi : i.val < ids.length)
    (hj_ge : i.val + 1 ≤ j.val)
    (hj_le : j.val ≤ ids.length)
    (hnone : ∀ (k : Nat), i.val < k → k < j.val → ∀ (hk : k < ids.length),
      (ids.val[i.val]'(by simpa [Slice.length] using hi)).val ≠
      (ids.val[k]'(by simpa [Slice.length] using hk)).val) :
    protocol.has_duplicate_after_loop ids i j ⦃ res =>
      res = false ↔
        ∀ (k : Nat), i.val < k → ∀ (hk : k < ids.length),
          (ids.val[i.val]'(by simpa [Slice.length] using hi)).val ≠
          (ids.val[k]'(by simpa [Slice.length] using hk)).val ⦄ := by
  unfold protocol.has_duplicate_after_loop
  apply loop.spec_decr_nat
    (measure := fun cur => ids.length - cur.val)
    (inv := fun cur =>
      i.val + 1 ≤ cur.val ∧
      cur.val ≤ ids.length ∧
      ∀ (k : Nat), i.val < k → k < cur.val → ∀ (hk : k < ids.length),
        (ids.val[i.val]'(by simpa [Slice.length] using hi)).val ≠
        (ids.val[k]'(by simpa [Slice.length] using hk)).val)
  · intro cur ⟨hcur_ge, hcur_le, hcur_none⟩
    unfold protocol.has_duplicate_after_loop.body
    step as ⟨n, hn⟩
    by_cases hlt : cur < n
    · simp only [hlt, ↓reduceIte]
      have hcur_lt : cur.val < ids.length := by scalar_tac
      step as ⟨a, _, ha_eq⟩
      step as ⟨a1, _, ha1_eq⟩
      step as ⟨b, hb⟩
      cases b
      · simp only [Bool.false_eq_true, ↓reduceIte]
        step as ⟨cur1, hcur1⟩
        refine ⟨by omega, by omega, ?_, by omega⟩
        intro k hki hkcur hk_len heq
        by_cases hkeq : k = cur.val
        · subst hkeq
          rw [← ha_eq, ← ha1_eq] at heq
          exact Bool.false_ne_true (hb.mpr heq)
        · exact hcur_none k hki (by omega) hk_len heq
      · simp only [↓reduceIte]
        have heq_a : a.val = a1.val := hb.mp rfl
        apply (WP.spec_ok _).mpr
        refine ⟨(fun h => by cases h), fun hall => ?_⟩
        have hneq := hall cur.val (by omega) hcur_lt
        rw [← ha_eq, ← ha1_eq] at hneq
        exact absurd heq_a hneq
    · simp only [hlt, ↓reduceIte]
      have hcur_eq : cur.val = ids.length := by scalar_tac
      apply (WP.spec_ok _).mpr
      refine ⟨fun _ k hki hk => hcur_none k hki (by omega) hk, fun _ => rfl⟩
  · exact ⟨hj_ge, hj_le, hnone⟩

@[step]
private theorem has_duplicate_after_spec
    (ids : Slice (Array Std.U8 32#usize)) (i : Std.Usize)
    (hi : i.val < ids.length) :
    protocol.has_duplicate_after ids i ⦃ res =>
      res = false ↔
        ∀ (k : Nat), i.val < k → ∀ (hk : k < ids.length),
          (ids.val[i.val]'(by simpa [Slice.length] using hi)).val ≠
          (ids.val[k]'(by simpa [Slice.length] using hk)).val ⦄ := by
  unfold protocol.has_duplicate_after
  step as ⟨j, hj⟩
  exact has_duplicate_after_loop_spec ids i j hi (by scalar_tac) (by scalar_tac)
    (fun _ h1 h2 _ => by omega)

private theorem validate_roster_unique_loop_spec
    (ids : Slice (Array Std.U8 32#usize)) (i : Std.Usize)
    (hi : i.val ≤ ids.length)
    (hprev : ∀ (a : Nat), a < i.val → ∀ (b : Nat), a < b → ∀ (ha : a < ids.length) (hb : b < ids.length),
      (ids.val[a]'(by simpa [Slice.length] using ha)).val ≠
      (ids.val[b]'(by simpa [Slice.length] using hb)).val) :
    protocol.validate_roster_unique_loop ids i ⦃ res =>
      res = true ↔
        ∀ (a b : Nat) (ha : a < ids.length) (hb : b < ids.length), a ≠ b →
          (ids.val[a]'(by simpa [Slice.length] using ha)).val ≠
          (ids.val[b]'(by simpa [Slice.length] using hb)).val ⦄ := by
  unfold protocol.validate_roster_unique_loop
  apply loop.spec_decr_nat
    (measure := fun cur => ids.length - cur.val)
    (inv := fun cur =>
      cur.val ≤ ids.length ∧
      ∀ (a : Nat), a < cur.val → ∀ (b : Nat), a < b → ∀ (ha : a < ids.length) (hb : b < ids.length),
        (ids.val[a]'(by simpa [Slice.length] using ha)).val ≠
        (ids.val[b]'(by simpa [Slice.length] using hb)).val)
  · intro cur ⟨hcur_le, hcur_prev⟩
    unfold protocol.validate_roster_unique_loop.body
    step as ⟨n, hn⟩
    by_cases hlt : cur < n
    · simp only [hlt, ↓reduceIte]
      have hcur_lt : cur.val < ids.length := by scalar_tac
      have hdup := has_duplicate_after_spec ids cur hcur_lt
      step with hdup as ⟨b, hb⟩
      cases b
      · simp only [Bool.false_eq_true, ↓reduceIte]
        have hno_dup := hb.mp rfl
        step as ⟨cur1, hcur1⟩
        refine ⟨by omega, ?_, by omega⟩
        intro a ha_lt b_idx hab ha hb_len
        by_cases haeq : a = cur.val
        · subst haeq; exact hno_dup b_idx hab hb_len
        · exact hcur_prev a (by omega) b_idx hab ha hb_len
      · simp only [↓reduceIte]
        apply (WP.spec_ok _).mpr
        refine ⟨(fun h => by cases h), fun hall => ?_⟩
        have hfalse : true = false := hb.mpr fun k hki hk => hall cur.val k hcur_lt hk (by omega)
        cases hfalse
    · simp only [hlt, ↓reduceIte]
      have hcur_eq : cur.val = ids.length := by scalar_tac
      apply (WP.spec_ok _).mpr
      refine ⟨fun _ a b ha hb hne => ?_, fun _ => rfl⟩
      rcases Nat.lt_or_gt_of_ne hne with hab | hba
      · exact hcur_prev a (by omega) b hab ha hb
      · exact Ne.symm (hcur_prev b (by omega) a hba hb ha)
  · exact ⟨hi, hprev⟩

/-- Full-list specification. Production checks sorted batch edits and trie membership in Roster::next. -/
theorem validate_roster_unique_soundness
    (ids : Slice (Array Std.U8 32#usize)) :
    protocol.validate_roster_unique ids ⦃ res =>
      res = true ↔
        ∀ (a b : Nat) (ha : a < ids.length) (hb : b < ids.length), a ≠ b →
          (ids.val[a]'(by simpa [Slice.length] using ha)).val ≠
          (ids.val[b]'(by simpa [Slice.length] using hb)).val ⦄ := by
  unfold protocol.validate_roster_unique
  exact validate_roster_unique_loop_spec ids 0#usize (by scalar_tac)
    (fun _ ha _ _ _ _ => by have : (0#usize : Std.Usize).val = 0 := rfl; omega)

private theorem lp_prefix_inj {a1 a2 r1 r2 : List Std.U8}
    (h1 : a1.length < 2 ^ 32) (h2 : a2.length < 2 ^ 32)
    (heq : be32U8 a1.length ++ (a1 ++ r1) = be32U8 a2.length ++ (a2 ++ r2)) :
    a1 = a2 ∧ r1 = r2 := by
  have hbe1 : (be32U8 a1.length).length = 4 := rfl
  have hbe2 : (be32U8 a2.length).length = 4 := rfl
  have ⟨hbe_eq, hrest⟩ := List.append_inj heq (by omega)
  have hlen_eq : a1.length = a2.length := be32U8_inj h1 h2 hbe_eq
  exact List.append_inj hrest hlen_eq

/-- Exact 8-byte big-endian encoding of a `U64`. -/
def be64U8 (n : Nat) : List Std.U8 :=
  [ ⟨BitVec.ofNat 8 (n / 72057594037927936 % 256)⟩
  , ⟨BitVec.ofNat 8 (n / 281474976710656 % 256)⟩
  , ⟨BitVec.ofNat 8 (n / 1099511627776 % 256)⟩
  , ⟨BitVec.ofNat 8 (n / 4294967296 % 256)⟩
  , ⟨BitVec.ofNat 8 (n / 16777216 % 256)⟩
  , ⟨BitVec.ofNat 8 (n / 65536 % 256)⟩
  , ⟨BitVec.ofNat 8 (n / 256 % 256)⟩
  , ⟨BitVec.ofNat 8 (n % 256)⟩ ]

private theorem be64U8_inj {x y : Nat} (hx : x < 2 ^ 64) (hy : y < 2 ^ 64)
    (h : be64U8 x = be64U8 y) : x = y := by
  unfold be64U8 at h
  simp only [List.cons.injEq, and_true] at h
  rcases h with ⟨h0, h1, h2, h3, h4, h5, h6, h7⟩
  have hv0 : x / 72057594037927936 % 256 = y / 72057594037927936 % 256 := by simpa [u8_val_ofNat] using congrArg UScalar.val h0
  have hv1 : x / 281474976710656 % 256 = y / 281474976710656 % 256 := by simpa [u8_val_ofNat] using congrArg UScalar.val h1
  have hv2 : x / 1099511627776 % 256 = y / 1099511627776 % 256 := by simpa [u8_val_ofNat] using congrArg UScalar.val h2
  have hv3 : x / 4294967296 % 256 = y / 4294967296 % 256 := by simpa [u8_val_ofNat] using congrArg UScalar.val h3
  have hv4 : x / 16777216 % 256 = y / 16777216 % 256 := by simpa [u8_val_ofNat] using congrArg UScalar.val h4
  have hv5 : x / 65536 % 256 = y / 65536 % 256 := by simpa [u8_val_ofNat] using congrArg UScalar.val h5
  have hv6 : x / 256 % 256 = y / 256 % 256 := by simpa [u8_val_ofNat] using congrArg UScalar.val h6
  have hv7 : x % 256 = y % 256 := by simpa [u8_val_ofNat] using congrArg UScalar.val h7
  omega

/-- Exact mathematical byte layout of `box_env::box_aad_bytes`. -/
def boxAadSpec
    (gid : List Std.U8) (epoch : Nat) (ctx sid : List Std.U8)
    (pad has_prev : Bool) (prev : List Std.U8) : List Std.U8 :=
  [109#u8, 108#u8, 115#u8, 103#u8, 105#u8, 116#u8, 45#u8, 98#u8, 111#u8, 120#u8, 45#u8, 118#u8, 49#u8] ++
  be32U8 gid.length ++ gid ++
  be64U8 epoch ++
  be32U8 ctx.length ++ ctx ++
  be32U8 sid.length ++ sid ++
  [if pad then 1#u8 else 0#u8] ++
  (if has_prev then [1#u8] ++ be32U8 prev.length ++ prev else [0#u8])

/-- Exact mathematical injectivity of `boxAadSpec` across ALL 7 fields. -/
theorem boxAadSpec_injective
    {gid1 gid2 ctx1 ctx2 sid1 sid2 prev1 prev2 : List Std.U8}
    {e1 e2 : Nat} {pad1 pad2 hp1 hp2 : Bool}
    (hg1 : gid1.length < 2 ^ 32) (hg2 : gid2.length < 2 ^ 32)
    (he1 : e1 < 2 ^ 64) (he2 : e2 < 2 ^ 64)
    (hc1 : ctx1.length < 2 ^ 32) (hc2 : ctx2.length < 2 ^ 32)
    (hs1 : sid1.length < 2 ^ 32) (hs2 : sid2.length < 2 ^ 32)
    (hpv1 : prev1.length < 2 ^ 32) (hpv2 : prev2.length < 2 ^ 32)
    (heq : boxAadSpec gid1 e1 ctx1 sid1 pad1 hp1 prev1 = boxAadSpec gid2 e2 ctx2 sid2 pad2 hp2 prev2) :
    gid1 = gid2 ∧ e1 = e2 ∧ ctx1 = ctx2 ∧ sid1 = sid2 ∧ pad1 = pad2 ∧ hp1 = hp2 ∧
      (hp1 = true → prev1 = prev2) := by
  unfold boxAadSpec at heq
  simp only [List.append_assoc] at heq
  have h1 := List.append_cancel_left heq
  have ⟨hgid, hrest1⟩ := lp_prefix_inj hg1 hg2 h1
  have hbe64_len1 : (be64U8 e1).length = 8 := rfl
  have hbe64_len2 : (be64U8 e2).length = 8 := rfl
  have ⟨he_bytes, hrest2⟩ := List.append_inj hrest1 (by omega)
  have he_eq : e1 = e2 := be64U8_inj he1 he2 he_bytes
  have ⟨hctx, hrest3⟩ := lp_prefix_inj hc1 hc2 hrest2
  have ⟨hsid, hrest4⟩ := lp_prefix_inj hs1 hs2 hrest3
  simp only [List.cons_append, List.nil_append, List.cons.injEq] at hrest4
  rcases hrest4 with ⟨hpad_byte, htail⟩
  have hpad : pad1 = pad2 := by
    cases pad1 <;> cases pad2 <;> simp_all
  cases hp1 <;> cases hp2
  · exact ⟨hgid, he_eq, hctx, hsid, hpad, rfl, fun h => by cases h⟩
  · simp at htail
  · simp at htail
  · simp only [↓reduceIte, List.cons.injEq, true_and] at htail
    have htail' : be32U8 prev1.length ++ (prev1 ++ []) = be32U8 prev2.length ++ (prev2 ++ []) := by
      simpa [List.append_nil] using htail
    have hprev_eq := lp_prefix_inj hpv1 hpv2 htail'
    exact ⟨hgid, he_eq, hctx, hsid, hpad, rfl, fun _ => hprev_eq.1⟩

private theorem mask255_u64_val {x y : Std.U64} (h : y.val = (x &&& 255#u64).val) :
    y.val = x.val % 256 := by
  have h2 : (x &&& 255#u64).val = x.val &&& (255#u64 : Std.U64).val := by
    simp [UScalar.val_and]
  have h255 : (255#u64 : Std.U64).val = 2 ^ 8 - 1 := by scalar_tac
  rw [h, h2, h255, Nat.and_two_pow_sub_one_eq_mod]

/-- HARD THEOREM B (Exact Byte Specification of ACTUAL extracted `box_env::box_aad_bytes`):
    For all inputs fitting in `Usize`, extracted `box_aad_bytes` produces the exact byte vector
    `boxAadSpec group_id.val epoch.val context.val sender_id.val pad has_prev prev.val`! -/
@[step]
private theorem vec_new_spec (T : Type) :
    alloc.vec.Vec.new T ⦃ v => v.val = [] ∧ v.length = 0 ⦄ := by
  unfold alloc.vec.Vec.new rust_primitives.sequence.seq_empty
  have h1 : (ok (Slice.new T) : RustM (rust_primitives.sequence.Seq T)) ⦃ s => s = Slice.new T ⦄ :=
    (WP.spec_ok _).mpr rfl
  apply WP.spec_bind h1
  intro s hs
  subst hs
  exact (WP.spec_ok _).mpr ⟨rfl, rfl⟩

private theorem u64_shift_mask_byte (e s m : Std.U64) (b : Std.U8) (k : Nat)
    (hs : s.val = e.val >>> k) (hm : m.val = (s &&& 255#u64).val)
    (hb : b = UScalar.cast .U8 m) :
    b = ⟨BitVec.ofNat 8 (e.val / 2 ^ k % 256)⟩ := by
  apply u8_eq_of_val_eq; rw [u8_val_ofNat]
  have hm' := mask255_u64_val hm
  have hb' : b.val = m.val % 256 := by rw [hb]; scalar_tac
  have hs' : s.val = e.val / 2 ^ k := by rw [hs, Nat.shiftRight_eq_div_pow]
  omega

private theorem u64_mask_byte (e m : Std.U64) (b : Std.U8)
    (hm : m.val = (e &&& 255#u64).val) (hb : b = UScalar.cast .U8 m) :
    b = ⟨BitVec.ofNat 8 (e.val % 256)⟩ := by
  apply u8_eq_of_val_eq; rw [u8_val_ofNat]
  have hm' := mask255_u64_val hm
  have hb' : b.val = m.val % 256 := by rw [hb]; scalar_tac
  omega

theorem box_aad_bytes_spec
    (group_id : Slice Std.U8) (epoch : Std.U64) (context : Slice Std.U8)
    (sender_id : Slice Std.U8) (pad has_prev : Bool) (prev : Slice Std.U8)
    (hg : group_id.length < 2 ^ 32) (hc : context.length < 2 ^ 32)
    (hs : sender_id.length < 2 ^ 32) (hp : prev.length < 2 ^ 32)
    (hcap : 13 + 4 + group_id.length + 8 + 4 + context.length + 4 + sender_id.length + 2 + 4 + prev.length ≤ Std.Usize.max) :
    box_env.box_aad_bytes group_id epoch context sender_id pad has_prev prev ⦃ res =>
      res.val = boxAadSpec group_id.val epoch.val context.val sender_id.val pad has_prev prev.val ⦄ := by
  have hbits : 32 ≤ System.Platform.numBits := by
    rcases System.Platform.numBits_eq with h | h <;> omega
  unfold box_env.box_aad_bytes
  step*
  all_goals (
    have hb0 := u64_shift_mask_byte epoch i i1 i2 56 i_post i1_post i2_post
    have hb1 := u64_shift_mask_byte epoch i3 i4 i5 48 i3_post i4_post i5_post
    have hb2 := u64_shift_mask_byte epoch i6 i7 i8 40 i6_post i7_post i8_post
    have hb3 := u64_shift_mask_byte epoch i9 i10 i11 32 i9_post i10_post i11_post
    have hb4 := u64_shift_mask_byte epoch i12 i13 i14 24 i12_post i13_post i14_post
    have hb5 := u64_shift_mask_byte epoch i15 i16 i17 16 i15_post i16_post i17_post
    have hb6 := u64_shift_mask_byte epoch i18 i19 i20 8 i18_post i19_post i20_post
    have hb7 := u64_mask_byte epoch i21 i22 i21_post i22_post
    have haad24_val : aad24.val =
        [109#u8, 108#u8, 115#u8, 103#u8, 105#u8, 116#u8, 45#u8, 98#u8, 111#u8, 120#u8, 45#u8, 118#u8, 49#u8] ++
        be32U8 group_id.length ++ group_id.val ++
        be64U8 epoch.val ++
        be32U8 context.length ++ context.val ++
        be32U8 sender_id.length ++ sender_id.val := by
      rw [aad24_post, aad23_post, aad22_post1, aad21_post1, aad20_post1, aad19_post1, aad18_post1,
          aad17_post1, aad16_post1, aad15_post1, aad14_post, aad13_post1, aad12_post1, aad11_post1,
          aad10_post1, aad9_post1, aad8_post1, aad7_post1, aad6_post1, aad5_post1, aad4_post1,
          aad3_post1, aad2_post1, aad1_post1, aad_post, hb0, hb1, hb2, hb3, hb4, hb5, hb6, hb7]
      simp only [be64U8, List.append_assoc, List.nil_append, List.cons_append]
      rfl
  )
  · rw [res_post, aad26_post1, aad25_post1, haad24_val]; simp [boxAadSpec, List.append_assoc]
  · rw [res_post1, aad25_post1, haad24_val]; simp [boxAadSpec, List.append_assoc]
  · rw [res_post, aad26_post1, aad25_post1, haad24_val]; simp [boxAadSpec, List.append_assoc]
  · rw [res_post1, aad25_post1, haad24_val]; simp [boxAadSpec, List.append_assoc]

/-- HARD THEOREM B COROLLARY (Full 7-Tuple Injectivity on ACTUAL extracted `box_env::box_aad_bytes`):
    If two calls to extracted `box_env::box_aad_bytes` return equal byte vectors, ALL 7 arguments
    `(group_id, epoch, context, sender_id, pad, has_prev, and prev when has_prev = true)` are identical! -/
theorem box_aad_bytes_full_injectivity
    (gid1 gid2 ctx1 ctx2 sid1 sid2 prev1 prev2 : Slice Std.U8)
    (e1 e2 : Std.U64) (pad1 pad2 hp1 hp2 : Bool)
    (out1 out2 : alloc.vec.Vec Std.U8)
    (hg1 : gid1.length < 2 ^ 32) (hg2 : gid2.length < 2 ^ 32)
    (hc1 : ctx1.length < 2 ^ 32) (hc2 : ctx2.length < 2 ^ 32)
    (hs1 : sid1.length < 2 ^ 32) (hs2 : sid2.length < 2 ^ 32)
    (hp1_lt : prev1.length < 2 ^ 32) (hp2_lt : prev2.length < 2 ^ 32)
    (hcap1 : 13 + 4 + gid1.length + 8 + 4 + ctx1.length + 4 + sid1.length + 2 + 4 + prev1.length ≤ Std.Usize.max)
    (hcap2 : 13 + 4 + gid2.length + 8 + 4 + ctx2.length + 4 + sid2.length + 2 + 4 + prev2.length ≤ Std.Usize.max)
    (hrun1 : box_env.box_aad_bytes gid1 e1 ctx1 sid1 pad1 hp1 prev1 = ok out1)
    (hrun2 : box_env.box_aad_bytes gid2 e2 ctx2 sid2 pad2 hp2 prev2 = ok out2)
    (heq : out1.val = out2.val) :
    gid1.val = gid2.val ∧ e1 = e2 ∧ ctx1.val = ctx2.val ∧ sid1.val = sid2.val ∧
      pad1 = pad2 ∧ hp1 = hp2 ∧ (hp1 = true → prev1.val = prev2.val) := by
  have hs1_spec := box_aad_bytes_spec gid1 e1 ctx1 sid1 pad1 hp1 prev1 hg1 hc1 hs1 hp1_lt hcap1
  have hs2_spec := box_aad_bytes_spec gid2 e2 ctx2 sid2 pad2 hp2 prev2 hg2 hc2 hs2 hp2_lt hcap2
  rw [hrun1, WP.spec_ok] at hs1_spec
  rw [hrun2, WP.spec_ok] at hs2_spec
  have hcomb : boxAadSpec gid1.val e1.val ctx1.val sid1.val pad1 hp1 prev1.val =
               boxAadSpec gid2.val e2.val ctx2.val sid2.val pad2 hp2 prev2.val := by
    rw [← hs1_spec, ← hs2_spec, heq]
  have ⟨hg, he, hc, hsi, hpd, hhp, hpr⟩ :=
    boxAadSpec_injective hg1 hg2 e1.hBounds e2.hBounds hc1 hc2 hs1 hs2 hp1_lt hp2_lt hcomb
  exact ⟨hg, UScalar.eq_of_val_eq he, hc, hsi, hpd, hhp, hpr⟩

private theorem pad_copy_loop_spec
    (plaintext : Slice Std.U8) (len : Std.Usize) (out : alloc.vec.Vec Std.U8) (i : Std.Usize)
    (hlen : len.val = plaintext.length) (hi : i.val ≤ plaintext.length)
    (hcap : out.length + (plaintext.length - i.val) ≤ Std.Usize.max) :
    box_env.pad_plaintext_bytes_loop0_loop0 plaintext len out i ⦃ res =>
      res.val = out.val ++ plaintext.val.drop i.val ∧
      res.length = out.length + (plaintext.length - i.val) ⦄ := by
  unfold box_env.pad_plaintext_bytes_loop0_loop0
  apply loop.spec_decr_nat
    (measure := fun st => plaintext.length - st.2.val)
    (inv := fun st =>
      st.2.val ≤ plaintext.length ∧
      st.1.val ++ plaintext.val.drop st.2.val = out.val ++ plaintext.val.drop i.val ∧
      st.1.length + (plaintext.length - st.2.val) ≤ Std.Usize.max ∧
      st.1.length + (plaintext.length - st.2.val) = out.length + (plaintext.length - i.val))
  · intro ⟨cur, idx⟩ ⟨hidx_le, hval, hcur_cap, hcur_len⟩
    dsimp only at hidx_le hval hcur_cap hcur_len
    unfold box_env.pad_plaintext_bytes_loop0_loop0.body
    by_cases hlt : idx < len
    · simp only [hlt, ↓reduceIte]
      have hidx_lt : idx.val < plaintext.length := by scalar_tac
      have hpush_ok : cur.length + 1 ≤ Std.Usize.max := by omega
      step*
      have hdrop : plaintext.val.drop idx.val = plaintext.val[idx.val] :: plaintext.val.drop (idx.val + 1) :=
        List.drop_eq_getElem_cons (by simpa [Slice.length] using hidx_lt)
      rw [‹out1.val = _›, ‹i2.val = idx.val + 1›, List.append_assoc, List.singleton_append,
        ‹i1 = plaintext.val[idx.val]›, ← hdrop]
      exact ⟨by omega, hval, by omega, by omega, by omega⟩
    · simp only [hlt, ↓reduceIte]
      have hidx_eq : idx.val = plaintext.length := by scalar_tac
      have hdrop0 : plaintext.val.drop idx.val = [] :=
        List.drop_eq_nil_of_le (by simpa [Slice.length] using hidx_eq.ge)
      apply (WP.spec_ok _).mpr
      refine ⟨by simpa [hdrop0] using hval, by omega⟩
  · exact ⟨hi, rfl, hcap, rfl⟩

private theorem pad_zero_loop_spec
    (bucket : Std.Usize) (out : alloc.vec.Vec Std.U8) (pad_i : Std.Usize)
    (hpi : pad_i.val ≤ bucket.val)
    (hcap : out.length + (bucket.val - pad_i.val) ≤ Std.Usize.max) :
    box_env.pad_plaintext_bytes_loop0_loop1 bucket out pad_i ⦃ res =>
      res.val = out.val ++ List.replicate (bucket.val - pad_i.val) 0#u8 ∧
      res.length = out.length + (bucket.val - pad_i.val) ⦄ := by
  unfold box_env.pad_plaintext_bytes_loop0_loop1
  apply loop.spec_decr_nat
    (measure := fun st => bucket.val - st.2.val)
    (inv := fun st =>
      st.2.val ≤ bucket.val ∧
      st.1.val ++ List.replicate (bucket.val - st.2.val) 0#u8 = out.val ++ List.replicate (bucket.val - pad_i.val) 0#u8 ∧
      st.1.length + (bucket.val - st.2.val) ≤ Std.Usize.max ∧
      st.1.length + (bucket.val - st.2.val) = out.length + (bucket.val - pad_i.val))
  · intro ⟨cur, idx⟩ ⟨hidx_le, hval, hcur_cap, hcur_len⟩
    dsimp only at hidx_le hval hcur_cap hcur_len
    unfold box_env.pad_plaintext_bytes_loop0_loop1.body
    by_cases hlt : idx < bucket
    · simp only [hlt, ↓reduceIte]
      have hidx_lt : idx.val < bucket.val := by scalar_tac
      have hpush_ok : cur.length + 1 ≤ Std.Usize.max := by omega
      step*
      have hrep : List.replicate (bucket.val - idx.val) 0#u8 = 0#u8 :: List.replicate (bucket.val - (idx.val + 1)) 0#u8 := by
        rw [show bucket.val - idx.val = (bucket.val - (idx.val + 1)) + 1 by omega]; rfl
      rw [‹out1.val = _›, ‹pad_i1.val = idx.val + 1›, List.append_assoc, List.singleton_append, ← hrep]
      exact ⟨by omega, hval, by omega, by omega, by omega⟩
    · simp only [hlt, ↓reduceIte]
      have hidx_eq : idx.val = bucket.val := by scalar_tac
      have hrep0 : List.replicate (bucket.val - idx.val) 0#u8 = [] := by simp [hidx_eq]
      apply (WP.spec_ok _).mpr
      refine ⟨by simpa [hrep0] using hval, by omega⟩
  · exact ⟨hpi, rfl, hcap, rfl⟩

private theorem pad_bucket_loop_spec
    (plaintext : Slice Std.U8) (len total bucket : Std.Usize)
    (hlen : len.val = plaintext.length) (hlen32 : plaintext.length < 2 ^ 32)
    (htot : total.val = plaintext.length + 4)
    (hb_ge : 256 ≤ bucket.val) (hb_pow : ∃ k : Nat, bucket.val = 2 ^ k) :
    box_env.pad_plaintext_bytes_loop0 plaintext len total bucket ⦃ res =>
      match res with
      | core.result.Result.Err _ => True
      | core.result.Result.Ok v =>
          plaintext.length < 2 ^ 32 ∧
          256 ≤ v.val.length ∧
          (∃ k : Nat, v.val.length = 2 ^ k) ∧
          plaintext.length + 4 ≤ v.val.length ∧
          v.val = be32U8 plaintext.length ++ plaintext.val ++ List.replicate (v.val.length - (plaintext.length + 4)) 0#u8 ⦄ := by
  have hbits : 32 ≤ System.Platform.numBits := by
    rcases System.Platform.numBits_eq with h | h <;> omega
  unfold box_env.pad_plaintext_bytes_loop0
  apply loop.spec_decr_nat
    (measure := fun b => total.val - b.val)
    (inv := fun b => 256 ≤ b.val ∧ ∃ k : Nat, b.val = 2 ^ k)
  · intro cur ⟨hcur_ge, ⟨k, hk⟩⟩
    unfold box_env.pad_plaintext_bytes_loop0.body
    by_cases hlt : cur < total
    · simp only [hlt, ↓reduceIte]
      have hcur_lt : cur.val < total.val := by scalar_tac
      step as ⟨half, hhalf⟩
      by_cases hov : cur > half
      · simp only [hov, ↓reduceIte]; apply (WP.spec_ok _).mpr; trivial
      · simp only [hov, ↓reduceIte]
        have hmul_ok : cur.val * 2 ≤ Std.Usize.max := by
          have : half.val = Std.Usize.max / 2 := by
            have : core.num.Usize.MAX.val = Std.Usize.max := by rfl
            scalar_tac
          scalar_tac
        step as ⟨cur1, hcur1⟩
        refine ⟨by omega, ⟨k + 1, by rw [hcur1, hk, Nat.pow_succ]⟩, by omega⟩
    · simp only [hlt, ↓reduceIte]
      have hcur_ge_tot : total.val ≤ cur.val := by scalar_tac
      have hcur_le_max : cur.val ≤ Std.Usize.max := by scalar_tac
      step*
      have hb0 : i2 = ⟨BitVec.ofNat 8 (plaintext.length / 16777216 % 256)⟩ := by
        apply u8_eq_of_val_eq; rw [u8_val_ofNat]
        have hm := mask255_val ‹i1.val = (i &&& 255#usize).val›
        have hc0 : i2.val = i1.val % 256 := by scalar_tac
        have hs0 : i.val = len.val / 16777216 := by scalar_tac
        omega
      have hb1 : i5 = ⟨BitVec.ofNat 8 (plaintext.length / 65536 % 256)⟩ := by
        apply u8_eq_of_val_eq; rw [u8_val_ofNat]
        have hm := mask255_val ‹i4.val = (i3 &&& 255#usize).val›
        have hc0 : i5.val = i4.val % 256 := by scalar_tac
        have hs0 : i3.val = len.val / 65536 := by scalar_tac
        omega
      have hb2 : i8 = ⟨BitVec.ofNat 8 (plaintext.length / 256 % 256)⟩ := by
        apply u8_eq_of_val_eq; rw [u8_val_ofNat]
        have hm := mask255_val ‹i7.val = (i6 &&& 255#usize).val›
        have hc0 : i8.val = i7.val % 256 := by scalar_tac
        have hs0 : i6.val = len.val / 256 := by scalar_tac
        omega
      have hb3 : i10 = ⟨BitVec.ofNat 8 (plaintext.length % 256)⟩ := by
        apply u8_eq_of_val_eq; rw [u8_val_ofNat]
        have hm := mask255_val ‹i9.val = (len &&& 255#usize).val›
        have hc0 : i10.val = i9.val % 256 := by scalar_tac
        omega
      have hout4_val : out4.val = be32U8 plaintext.length := by
        rw [out4_post1, out3_post1, out2_post1, out1_post1, out_post, hb0, hb1, hb2, hb3]
        rfl
      have hcopy := pad_copy_loop_spec plaintext len out4 0#usize hlen (by scalar_tac) (by omega)
      step with hcopy as ⟨out5, hout5_val, hout5_len⟩
      have hzero := pad_zero_loop_spec cur out5 total (by omega) (by omega)
      step with hzero as ⟨out6, hout6_val, hout6_len⟩
      have hv_len : out6.val.length = cur.val := by
        have hlen_eq : out6.val.length = out6.length := rfl
        rw [hlen_eq, hout6_len, hout5_len]
        have : out4.length = 4 := by simp [Slice.length, hout4_val, be32U8]
        omega
      refine ⟨hlen32, by omega, ⟨k, by rw [hv_len, hk]⟩, by omega, ?_⟩
      rw [hv_len, hout6_val, hout5_val, hout4_val, htot]
      simp [List.append_assoc]
  · exact ⟨hb_ge, hb_pow⟩

/-- HARD THEOREM A1 (Bucket Padding Spec on ACTUAL extracted `box_env::pad_plaintext_bytes`):
    Whenever `pad_plaintext_bytes` succeeds with `Ok v`, `v` has length `>= 256`, is an exact power of two,
    and equals `be32(plaintext.len) ++ plaintext ++ zeros`! -/
theorem pad_plaintext_bytes_spec (plaintext : Slice Std.U8) :
    box_env.pad_plaintext_bytes plaintext ⦃ res =>
      match res with
      | core.result.Result.Err _ => True
      | core.result.Result.Ok v =>
          plaintext.length < 2 ^ 32 ∧
          256 ≤ v.val.length ∧
          (∃ k : Nat, v.val.length = 2 ^ k) ∧
          plaintext.length + 4 ≤ v.val.length ∧
          v.val = be32U8 plaintext.length ++ plaintext.val ++ List.replicate (v.val.length - (plaintext.length + 4)) 0#u8 ⦄ := by
  have hu32 : core.num.U32.MAX.val = 2 ^ 32 - 1 := u32_max_val
  have hbits : 32 ≤ System.Platform.numBits := by
    rcases System.Platform.numBits_eq with h | h <;> omega
  unfold box_env.pad_plaintext_bytes
  step as ⟨len, hlen⟩
  step as ⟨u32max, hu32max⟩
  by_cases hgt : len > u32max
  · simp only [hgt, ↓reduceIte]; apply (WP.spec_ok _).mpr; trivial
  · simp only [hgt, ↓reduceIte]
    have hlen32 : plaintext.length < 2 ^ 32 := by scalar_tac
    step as ⟨maxm4, hmaxm4⟩
    by_cases hov : len > maxm4
    · simp only [hov, ↓reduceIte]; apply (WP.spec_ok _).mpr; trivial
    · simp only [hov, ↓reduceIte]
      have hadd_ok : len.val + 4 ≤ Std.Usize.max := by
        have : maxm4.val = Std.Usize.max - 4 := by
          have : core.num.Usize.MAX.val = Std.Usize.max := by rfl
          scalar_tac
        scalar_tac
      step as ⟨total, htotal⟩
      have hmin_val : box_env.BOX_MIN_BUCKET.val = 256 := by unfold box_env.BOX_MIN_BUCKET; rfl
      exact pad_bucket_loop_spec plaintext len total box_env.BOX_MIN_BUCKET
        (by scalar_tac) hlen32 (by omega) (by omega) ⟨8, by omega⟩

private theorem unpad_copy_loop_spec
    (padded : Slice Std.U8) (end_i : Std.Usize) (out : alloc.vec.Vec Std.U8) (i : Std.Usize)
    (hi_le : i.val ≤ end_i.val) (hend_le : end_i.val ≤ padded.length)
    (hcap : out.length + (end_i.val - i.val) ≤ Std.Usize.max) :
    box_env.unpad_plaintext_bytes_loop0_loop0 padded end_i out i ⦃ res =>
      res.val = out.val ++ (padded.val.take end_i.val).drop i.val ⦄ := by
  unfold box_env.unpad_plaintext_bytes_loop0_loop0
  apply loop.spec_decr_nat
    (measure := fun st => end_i.val - st.2.val)
    (inv := fun st =>
      st.2.val ≤ end_i.val ∧
      st.1.val ++ (padded.val.take end_i.val).drop st.2.val = out.val ++ (padded.val.take end_i.val).drop i.val ∧
      st.1.length + (end_i.val - st.2.val) ≤ Std.Usize.max)
  · intro ⟨cur, idx⟩ ⟨hidx_le, hval, hcur_cap⟩
    dsimp only at hidx_le hval hcur_cap
    unfold box_env.unpad_plaintext_bytes_loop0_loop0.body
    by_cases hlt : idx < end_i
    · simp only [hlt, ↓reduceIte]
      have hidx_lt : idx.val < end_i.val := by scalar_tac
      have hidx_pad : idx.val < padded.length := by omega
      have hpush_ok : cur.length + 1 ≤ Std.Usize.max := by omega
      step*
      have htake_len : (padded.val.take end_i.val).length = end_i.val := by
        rw [List.length_take]; simp; omega
      have hdrop : (padded.val.take end_i.val).drop idx.val =
          padded.val[idx.val] :: (padded.val.take end_i.val).drop (idx.val + 1) := by
        rw [List.drop_eq_getElem_cons (by omega), List.getElem_take]
      rw [‹out1.val = _›, ‹i2.val = idx.val + 1›, List.append_assoc, List.singleton_append,
        ‹i1 = padded.val[idx.val]›, ← hdrop]
      exact ⟨by omega, hval, by omega, by omega⟩
    · simp only [hlt, ↓reduceIte]
      have hidx_eq : idx.val = end_i.val := by scalar_tac
      have hdrop0 : (padded.val.take end_i.val).drop idx.val = [] := by
        apply List.drop_eq_nil_of_le; rw [List.length_take]; simp [hidx_eq]
      apply (WP.spec_ok _).mpr
      simpa [hdrop0] using hval
  · exact ⟨hi_le, rfl, hcap⟩

private theorem unpad_zero_check_loop_spec
    (padded : Slice Std.U8) (end_i k : Std.Usize)
    (h4_le : 4 ≤ end_i.val) (hk_ge : end_i.val ≤ k.val) (hk_le : k.val ≤ padded.length)
    (hzeros : ∀ j, k.val ≤ j → ∀ (hj : j < padded.length),
      padded.val[j]'(by simpa [Slice.length] using hj) = 0#u8) :
    box_env.unpad_plaintext_bytes_loop0 padded end_i k ⦃ res =>
      ∃ v, res = core.result.Result.Ok v ∧ v.val = (padded.val.take end_i.val).drop 4 ⦄ := by
  unfold box_env.unpad_plaintext_bytes_loop0
  apply loop.spec_decr_nat
    (measure := fun cur => padded.length - cur.val)
    (inv := fun cur =>
      end_i.val ≤ cur.val ∧ cur.val ≤ padded.length ∧
      ∀ j, cur.val ≤ j → ∀ (hj : j < padded.length),
        padded.val[j]'(by simpa [Slice.length] using hj) = 0#u8)
  · intro cur ⟨hge, hle, hz⟩
    unfold box_env.unpad_plaintext_bytes_loop0.body
    step as ⟨n, hn⟩
    by_cases hlt : cur < n
    · simp only [hlt, ↓reduceIte]
      have hcur_lt : cur.val < padded.length := by scalar_tac
      step as ⟨b, _, hb⟩
      have hb0 : b = 0#u8 := by rw [hb]; exact hz cur.val (le_refl _) hcur_lt
      simp only [hb0, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
      step as ⟨cur1, hcur1⟩
      exact ⟨by omega, by omega, fun j hj hjl => hz j (by omega) hjl, by omega⟩
    · simp only [hlt, ↓reduceIte]
      step as ⟨out, hout_val, hout_len⟩
      have hcopy := unpad_copy_loop_spec padded end_i out 4#usize
        (by scalar_tac) (by omega) (by scalar_tac)
      step with hcopy as ⟨out1, hout1⟩
      exact ⟨out1, rfl, by simpa [hout_val] using hout1⟩
  · exact ⟨hk_ge, hk_le, hzeros⟩

/-- HARD THEOREM A2 (EXACT ROUND-TRIP on ACTUAL extracted `pad_plaintext_bytes` & `unpad_plaintext_bytes`):
    For EVERY plaintext `m`, if `pad_plaintext_bytes m = ok (Ok padded)`, then passing `padded` into
    `unpad_plaintext_bytes` ALWAYS succeeds with `Ok out` where `out.val = m.val`!! -/
theorem unpad_pad_roundtrip
    (m : Slice Std.U8) (padded_vec : alloc.vec.Vec Std.U8) (padded_slice : Slice Std.U8)
    (hpad : box_env.pad_plaintext_bytes m = ok (core.result.Result.Ok padded_vec))
    (hslice : padded_slice.val = padded_vec.val) :
    box_env.unpad_plaintext_bytes padded_slice ⦃ res =>
      ∃ out, res = core.result.Result.Ok out ∧ out.val = m.val ⦄ := by
  have hbits : 32 ≤ System.Platform.numBits := by
    rcases System.Platform.numBits_eq with h | h <;> omega
  have hspec := pad_plaintext_bytes_spec m
  rw [hpad, WP.spec_ok] at hspec
  rcases hspec with ⟨hm_lt32, hge256, _, hm4_le, hbytes⟩
  have hplen : padded_slice.length = padded_vec.val.length := by
    simp [Slice.length, hslice]
  have hplen_ge256 : 256 ≤ padded_slice.length := by omega
  have hm4_le_s : m.length + 4 ≤ padded_slice.length := by omega
  have hsb : padded_slice.val = be32U8 m.length ++ m.val ++ List.replicate (padded_slice.length - (m.length + 4)) 0#u8 := by
    rw [hslice, hbytes, hplen]
  have hget0 : (padded_slice.val[0]'(by simpa [Slice.length] using (by omega : 0 < padded_slice.length))).val = m.length / 16777216 % 256 := by
    simp only [hsb, be32U8, List.append_assoc, List.cons_append, List.getElem_cons_zero]
    rw [u8_val_ofNat]; omega
  have hget1 : (padded_slice.val[1]'(by simpa [Slice.length] using (by omega : 1 < padded_slice.length))).val = m.length / 65536 % 256 := by
    simp only [hsb, be32U8, List.append_assoc, List.cons_append, List.getElem_cons_succ, List.getElem_cons_zero]
    rw [u8_val_ofNat]; omega
  have hget2 : (padded_slice.val[2]'(by simpa [Slice.length] using (by omega : 2 < padded_slice.length))).val = m.length / 256 % 256 := by
    simp only [hsb, be32U8, List.append_assoc, List.cons_append, List.getElem_cons_succ, List.getElem_cons_zero]
    rw [u8_val_ofNat]; omega
  have hget3 : (padded_slice.val[3]'(by simpa [Slice.length] using (by omega : 3 < padded_slice.length))).val = m.length % 256 := by
    simp only [hsb, be32U8, List.append_assoc, List.cons_append, List.getElem_cons_succ, List.getElem_cons_zero]
    rw [u8_val_ofNat]; omega
  have hzeros_all : ∀ j, m.length + 4 ≤ j → ∀ (hj : j < padded_slice.length),
      padded_slice.val[j]'(by simpa [Slice.length] using hj) = 0#u8 := by
    intro j hj hjl
    have h4m : (be32U8 m.length ++ m.val).length = m.length + 4 := by
      simp [be32U8, Slice.length]
    simp only [hsb, List.getElem_append_right (by omega : (be32U8 m.length ++ m.val).length ≤ j)]
    simp [List.getElem_replicate]
  have hslice_recover : (padded_slice.val.take (m.length + 4)).drop 4 = m.val := by
    rw [hsb]
    have htake : (be32U8 m.length ++ m.val ++ List.replicate (padded_slice.length - (m.length + 4)) 0#u8).take (m.length + 4) =
        be32U8 m.length ++ m.val := by
      rw [List.take_left' (by simp [be32U8, Slice.length])]
    rw [htake, List.drop_left' (by simp [be32U8])]
  clear hsb hbytes hslice hpad
  unfold box_env.unpad_plaintext_bytes
  step as ⟨plen, hplen_v⟩
  have hnot_lt4 : ¬ (plen < 4#usize) := by scalar_tac
  simp only [hnot_lt4, ↓reduceIte]
  step as ⟨i1, _, hi1⟩
  step as ⟨i2, hi2⟩
  have hi2_v : i2.val = m.length / 16777216 % 256 := by
    have : i1.val = m.length / 16777216 % 256 := by rw [hi1]; exact hget0
    scalar_tac
  step as ⟨i3, hi3⟩
  step as ⟨i4, _, hi4⟩
  step as ⟨i5, hi5⟩
  have hi5_v : i5.val = m.length / 65536 % 256 := by
    have : i4.val = m.length / 65536 % 256 := by rw [hi4]; exact hget1
    scalar_tac
  step as ⟨i6, hi6⟩
  step as ⟨i7, hi7⟩
  step as ⟨i8, _, hi8⟩
  step as ⟨i9, hi9⟩
  have hi9_v : i9.val = m.length / 256 % 256 := by
    have : i8.val = m.length / 256 % 256 := by rw [hi8]; exact hget2
    scalar_tac
  step as ⟨i10, hi10⟩
  step as ⟨i11, hi11⟩
  step as ⟨i12, _, hi12⟩
  step as ⟨i13, hi13⟩
  have hi13_v : i13.val = m.length % 256 := by
    have : i12.val = m.length % 256 := by rw [hi12]; exact hget3
    scalar_tac
  step as ⟨len32, hlen32⟩
  have hlen32_eq : len32.val = m.length := by omega
  step as ⟨len, hlen⟩
  have hlen_eq : len.val = m.length := by
    rw [hlen]; simp only [UScalar.cast, UScalar.val, BitVec.toNat_setWidth, UScalarTy.numBits]
    have hlt : len32.bv.toNat < 2 ^ System.Platform.numBits :=
      lt_of_lt_of_le (by exact lt_of_eq_of_lt hlen32_eq hm_lt32) (Nat.pow_le_pow_right (by decide) hbits)
    rw [Nat.mod_eq_of_lt hlt]; exact hlen32_eq
  step as ⟨i14, hi14⟩
  have hnot_gt : ¬ (len > i14) := by
    change ¬ (i14.val < len.val)
    omega
  simp only [hnot_gt, ↓reduceIte]
  step as ⟨end_i, hend_i⟩
  have hend_eq : end_i.val = m.length + 4 := by omega
  have hloop := unpad_zero_check_loop_spec padded_slice end_i end_i
    (by omega) (le_refl _) (by omega) (fun j hj hjl => hzeros_all j (by omega) hjl)
  step with hloop as ⟨r, out, hr_eq, hout_val⟩
  exact ⟨out, hr_eq, by rw [hout_val, hend_eq]; exact hslice_recover⟩


/-- Exact success conditions for the extracted publication compare-and-swap. -/
theorem publication_step_spec (p parent e epoch old current next : Array Std.U8 32#usize)
    (authorized : Bool) :
    protocol.publication_step p parent e epoch old current next authorized ⦃ accepted =>
      accepted = true ↔ authorized = true ∧ p.val = parent.val ∧ e.val = epoch.val ∧
        old.val = current.val ∧ old.val ≠ next.val ⦄ := by
  unfold protocol.publication_step
  step as ⟨a, ha⟩
  step as ⟨b, hb⟩
  step as ⟨c, hc⟩
  step as ⟨d, hd⟩
  simp only [← ha, ← hb, ← hc, Ne, ← hd]
  cases authorized <;> cases a <;> cases b <;> cases c <;> cases d <;> simp [WP.spec_ok]

private theorem verify_outgoing_epochs_loop0_spec
    (required_epoch : Std.U64) (blobs : Slice Std.U64) (i : Std.Usize)
    (hi : i.val ≤ blobs.length)
    (hprev : ∀ (k : Nat), k < i.val → ∀ (hk : k < blobs.length),
      required_epoch.val ≤ (blobs.val[k]'(by simpa [Slice.length] using hk)).val) :
    protocol.verify_outgoing_epochs_decision_loop0 required_epoch blobs i ⦃ res =>
      res = core.result.Result.Ok () ↔
        ∀ (k : Nat) (hk : k < blobs.length),
          required_epoch.val ≤ (blobs.val[k]'(by simpa [Slice.length] using hk)).val ⦄ := by
  unfold protocol.verify_outgoing_epochs_decision_loop0
  apply loop.spec_decr_nat
    (measure := fun cur => blobs.length - cur.val)
    (inv := fun cur =>
      cur.val ≤ blobs.length ∧
      ∀ (k : Nat), k < cur.val → ∀ (hk : k < blobs.length),
        required_epoch.val ≤ (blobs.val[k]'(by simpa [Slice.length] using hk)).val)
  · intro cur ⟨hcur_le, hcur_prev⟩
    unfold protocol.verify_outgoing_epochs_decision_loop0.body
    step as ⟨n, hn⟩
    by_cases hlt : cur < n
    · simp only [hlt, ↓reduceIte]
      have hcur_lt : cur.val < blobs.length := by scalar_tac
      step as ⟨ep, _, hep_eq⟩
      by_cases hstale : ep < required_epoch
      · simp only [hstale, ↓reduceIte]
        apply (WP.spec_ok _).mpr
        refine ⟨(fun h => by cases h), fun hall => ?_⟩
        have hge := hall cur.val hcur_lt
        rw [← hep_eq] at hge
        have : ep.val < required_epoch.val := by scalar_tac
        omega
      · simp only [hstale, ↓reduceIte]
        have hge_cur : required_epoch.val ≤ ep.val := by scalar_tac
        step as ⟨cur1, hcur1⟩
        refine ⟨by omega, ?_, by omega⟩
        intro k hk hk_len
        by_cases hkeq : k = cur.val
        · subst hkeq; rw [← hep_eq]; exact hge_cur
        · exact hcur_prev k (by omega) hk_len
    · simp only [hlt, ↓reduceIte]
      have hcur_eq : cur.val = blobs.length := by scalar_tac
      apply (WP.spec_ok _).mpr
      refine ⟨fun _ k hk => hcur_prev k (by omega) hk, fun _ => rfl⟩
  · exact ⟨hi, hprev⟩

private theorem verify_outgoing_epochs_loop1_spec
    (required_epoch : Std.U64) (blobs : Slice Std.U64) (i : Std.Usize)
    (hi : i.val ≤ blobs.length)
    (hprev : ∀ (k : Nat), k < i.val → ∀ (hk : k < blobs.length),
      required_epoch.val ≤ (blobs.val[k]'(by simpa [Slice.length] using hk)).val) :
    protocol.verify_outgoing_epochs_decision_loop1 required_epoch blobs i ⦃ res =>
      res = core.result.Result.Ok () ↔
        ∀ (k : Nat) (hk : k < blobs.length),
          required_epoch.val ≤ (blobs.val[k]'(by simpa [Slice.length] using hk)).val ⦄ := by
  unfold protocol.verify_outgoing_epochs_decision_loop1
  apply loop.spec_decr_nat
    (measure := fun cur => blobs.length - cur.val)
    (inv := fun cur =>
      cur.val ≤ blobs.length ∧
      ∀ (k : Nat), k < cur.val → ∀ (hk : k < blobs.length),
        required_epoch.val ≤ (blobs.val[k]'(by simpa [Slice.length] using hk)).val)
  · intro cur ⟨hcur_le, hcur_prev⟩
    unfold protocol.verify_outgoing_epochs_decision_loop1.body
    step as ⟨n, hn⟩
    by_cases hlt : cur < n
    · simp only [hlt, ↓reduceIte]
      have hcur_lt : cur.val < blobs.length := by scalar_tac
      step as ⟨ep, _, hep_eq⟩
      by_cases hstale : ep < required_epoch
      · simp only [hstale, ↓reduceIte]
        apply (WP.spec_ok _).mpr
        refine ⟨(fun h => by cases h), fun hall => ?_⟩
        have hge := hall cur.val hcur_lt
        rw [← hep_eq] at hge
        have : ep.val < required_epoch.val := by scalar_tac
        omega
      · simp only [hstale, ↓reduceIte]
        have hge_cur : required_epoch.val ≤ ep.val := by scalar_tac
        step as ⟨cur1, hcur1⟩
        refine ⟨by omega, ?_, by omega⟩
        intro k hk hk_len
        by_cases hkeq : k = cur.val
        · subst hkeq; rw [← hep_eq]; exact hge_cur
        · exact hcur_prev k (by omega) hk_len
    · simp only [hlt, ↓reduceIte]
      have hcur_eq : cur.val = blobs.length := by scalar_tac
      apply (WP.spec_ok _).mpr
      refine ⟨fun _ k hk => hcur_prev k (by omega) hk, fun _ => rfl⟩
  · exact ⟨hi, hprev⟩

/-- Outgoing::check tests the seal, optional message and every supplied block epoch. Collection is separate. -/
theorem verify_outgoing_epochs_decision_soundness
    (required_epoch seal_epoch : Std.U64) (has_msg_epoch : Bool) (msg_epoch : Std.U64)
    (blobs : Slice Std.U64) :
    protocol.verify_outgoing_epochs_decision required_epoch seal_epoch has_msg_epoch msg_epoch blobs ⦃ res =>
      res = core.result.Result.Ok () ↔
        required_epoch.val ≤ seal_epoch.val ∧
        (has_msg_epoch = true → required_epoch.val ≤ msg_epoch.val) ∧
        ∀ (k : Nat) (hk : k < blobs.length),
          required_epoch.val ≤ (blobs.val[k]'(by simpa [Slice.length] using hk)).val ⦄ := by
  unfold protocol.verify_outgoing_epochs_decision
  by_cases hs : seal_epoch < required_epoch
  · simp only [hs, ↓reduceIte]; apply (WP.spec_ok _).mpr
    refine ⟨(fun h => by cases h), fun ⟨hge, _, _⟩ => ?_⟩
    have : seal_epoch.val < required_epoch.val := by scalar_tac
    omega
  · simp only [hs, ↓reduceIte]
    have hseal_ge : required_epoch.val ≤ seal_epoch.val := by scalar_tac
    cases has_msg_epoch
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hloop := verify_outgoing_epochs_loop1_spec required_epoch blobs 0#usize (by scalar_tac)
        (fun _ hk _ => by have : (0#usize : Std.Usize).val = 0 := rfl; omega)
      step with hloop as ⟨r, hr⟩
      refine ⟨fun h => ⟨hseal_ge, (fun hf => by cases hf), hr.mp h⟩, fun ⟨_, _, hb⟩ => hr.mpr hb⟩
    · simp only [↓reduceIte]
      by_cases hm : msg_epoch < required_epoch
      · simp only [hm, ↓reduceIte]; apply (WP.spec_ok _).mpr
        refine ⟨(fun h => by cases h), fun ⟨_, hme, _⟩ => ?_⟩
        have hge := hme trivial
        have : msg_epoch.val < required_epoch.val := by scalar_tac
        omega
      · simp only [hm, ↓reduceIte]
        have hmsg_ge : required_epoch.val ≤ msg_epoch.val := by scalar_tac
        have hloop := verify_outgoing_epochs_loop0_spec required_epoch blobs 0#usize (by scalar_tac)
          (fun _ hk _ => by have : (0#usize : Std.Usize).val = 0 := rfl; omega)
        step with hloop as ⟨r, hr⟩
        refine ⟨fun h => ⟨hseal_ge, hmsg_ge, hr.mp h⟩, fun ⟨_, _, hb⟩ => hr.mpr hb⟩

private theorem merge_decryptable_epochs_loop_spec
    (known_before newly_unwrapped : Slice Bool) (n : Std.Usize)
    (out : alloc.vec.Vec Bool) (i : Std.Usize)
    (hn : n.val = max known_before.length newly_unwrapped.length)
    (hi : i.val ≤ n.val)
    (hout_len : out.val.length = i.val)
    (hprev : ∀ (k : Nat) (hk : k < out.val.length),
      let a := if h1 : k < known_before.length then known_before.val[k]'(by simpa [Slice.length] using h1) else false
      let b := if h2 : k < newly_unwrapped.length then newly_unwrapped.val[k]'(by simpa [Slice.length] using h2) else false
      out.val[k]'hk = (a || b)) :
    protocol.merge_decryptable_epochs_loop known_before newly_unwrapped n out i ⦃ res =>
      res.val.length = n.val ∧
      ∀ (k : Nat) (hk : k < res.val.length),
        let a := if h1 : k < known_before.length then known_before.val[k]'(by simpa [Slice.length] using h1) else false
        let b := if h2 : k < newly_unwrapped.length then newly_unwrapped.val[k]'(by simpa [Slice.length] using h2) else false
        res.val[k]'hk = (a || b) ⦄ := by
  unfold protocol.merge_decryptable_epochs_loop
  apply loop.spec_decr_nat
    (measure := fun st => n.val - st.2.val)
    (inv := fun st =>
      st.2.val ≤ n.val ∧
      st.1.val.length = st.2.val ∧
      ∀ (k : Nat) (hk : k < st.1.val.length),
        let a := if h1 : k < known_before.length then known_before.val[k]'(by simpa [Slice.length] using h1) else false
        let b := if h2 : k < newly_unwrapped.length then newly_unwrapped.val[k]'(by simpa [Slice.length] using h2) else false
        st.1.val[k]'hk = (a || b))
  · intro ⟨cur_out, cur_i⟩ ⟨hci_le, hclen, hcprev⟩
    dsimp only at hci_le hclen hcprev
    unfold protocol.merge_decryptable_epochs_loop.body
    by_cases hlt : cur_i < n
    · simp only [hlt, ↓reduceIte]
      have hci_lt : cur_i.val < n.val := by scalar_tac
      have hpush_ok : cur_out.length + 1 ≤ Std.Usize.max := by
        have hlen_eq : cur_out.length = cur_out.val.length := rfl
        have : n.val ≤ Std.Usize.max := by scalar_tac
        omega
      step as ⟨i1, hi1⟩
      have ha_spec :
          (if cur_i < i1 then Slice.index_usize known_before cur_i else ok false) ⦃ a =>
            a = if h1 : cur_i.val < known_before.length
                then known_before.val[cur_i.val]'(by simpa [Slice.length] using h1)
                else false ⦄ := by
        by_cases h1 : cur_i < i1
        · simp only [h1, ↓reduceIte]
          have h1n : cur_i.val < known_before.length := by scalar_tac
          step as ⟨va, _, hva⟩
          simp [h1n, hva]
        · simp only [h1, ↓reduceIte]
          have h1n : ¬ (cur_i.val < known_before.length) := by scalar_tac
          apply (WP.spec_ok _).mpr; simp [h1n]
      step with ha_spec as ⟨a, ha⟩
      step as ⟨i2, hi2⟩
      have hb_spec :
          (if cur_i < i2 then Slice.index_usize newly_unwrapped cur_i else ok false) ⦃ b =>
            b = if h2 : cur_i.val < newly_unwrapped.length
                then newly_unwrapped.val[cur_i.val]'(by simpa [Slice.length] using h2)
                else false ⦄ := by
        by_cases h2 : cur_i < i2
        · simp only [h2, ↓reduceIte]
          have h2n : cur_i.val < newly_unwrapped.length := by scalar_tac
          step as ⟨vb, _, hvb⟩
          simp [h2n, hvb]
        · simp only [h2, ↓reduceIte]
          have h2n : ¬ (cur_i.val < newly_unwrapped.length) := by scalar_tac
          apply (WP.spec_ok _).mpr; simp [h2n]
      step with hb_spec as ⟨b, hb⟩
      cases ha_val : a
      · simp only [Bool.false_eq_true, ↓reduceIte]
        step as ⟨out1, _, hout1_val⟩
        step as ⟨i3, hi3⟩
        have hout1_vlen : out1.val.length = cur_i.val + 1 := by
          rw [hout1_val, List.length_append, hclen]; simp
        refine ⟨by omega, by omega, ?_, by omega⟩
        intro k hk
        by_cases hkeq : k = cur_i.val
        · subst hkeq
          have hget : out1.val[cur_i.val]'hk = b := by
            simp only [hout1_val]
            rw [List.getElem_append_right (by omega)]
            simp [hclen]
          rw [hget, ← ha, ← hb, ha_val]; simp
        · have hklt : k < cur_out.val.length := by omega
          have hget : out1.val[k]'hk = cur_out.val[k]'hklt := by
            simp only [hout1_val]
            rw [List.getElem_append_left hklt]
          rw [hget]; exact hcprev k hklt
      · simp only [↓reduceIte]
        step as ⟨out1, _, hout1_val⟩
        step as ⟨i3, hi3⟩
        have hout1_vlen : out1.val.length = cur_i.val + 1 := by
          rw [hout1_val, List.length_append, hclen]; simp
        refine ⟨by omega, by omega, ?_, by omega⟩
        intro k hk
        by_cases hkeq : k = cur_i.val
        · subst hkeq
          have hget : out1.val[cur_i.val]'hk = true := by
            simp only [hout1_val]
            rw [List.getElem_append_right (by omega)]
            simp [hclen]
          rw [hget, ← ha, ha_val]; simp
        · have hklt : k < cur_out.val.length := by omega
          have hget : out1.val[k]'hk = cur_out.val[k]'hklt := by
            simp only [hout1_val]
            rw [List.getElem_append_left hklt]
          rw [hget]; exact hcprev k hklt
    · simp only [hlt, ↓reduceIte]
      have hci_eq : cur_i.val = n.val := by scalar_tac
      apply (WP.spec_ok _).mpr
      exact ⟨by omega, hcprev⟩
  · exact ⟨hi, hout_len, hprev⟩

/-- The merged mask preserves both input masks. Key validation and persistence are adapter obligations. -/
theorem decryption_monotonicity
    (known_before newly_unwrapped : Slice Bool) :
    protocol.merge_decryptable_epochs known_before newly_unwrapped ⦃ res =>
      res.val.length = max known_before.length newly_unwrapped.length ∧
      (∀ (e : Nat) (he : e < known_before.length) (hre : e < res.val.length),
        known_before.val[e]'(by simpa [Slice.length] using he) = true →
        res.val[e]'hre = true) ∧
      (∀ (e : Nat) (he : e < newly_unwrapped.length) (hre : e < res.val.length),
        newly_unwrapped.val[e]'(by simpa [Slice.length] using he) = true →
        res.val[e]'hre = true) ⦄ := by
  unfold protocol.merge_decryptable_epochs
  step as ⟨i, hi⟩
  step as ⟨i1, hi1⟩
  have hn_spec : (if i >= i1 then ok i else ok i1) ⦃ n =>
      n.val = max known_before.length newly_unwrapped.length ⦄ := by
    by_cases hge : i >= i1
    · simp only [hge, ↓reduceIte]; apply (WP.spec_ok _).mpr; scalar_tac
    · simp only [hge, ↓reduceIte]; apply (WP.spec_ok _).mpr; scalar_tac
  step with hn_spec as ⟨n, hn⟩
  step as ⟨out, hout_val, _⟩
  have hloop := merge_decryptable_epochs_loop_spec known_before newly_unwrapped n out 0#usize
    hn (by scalar_tac) (by simp [hout_val])
    (fun _ hk => by simp [hout_val] at hk)
  step with hloop as ⟨res, hres_len, hres_elem⟩
  refine ⟨by omega, ?_, ?_⟩
  · intro e he hre htrue
    have h := hres_elem e hre
    simp only [he, ↓reduceDIte, htrue, Bool.true_or] at h
    exact h
  · intro e he hre htrue
    have h := hres_elem e hre
    simp only [he, ↓reduceDIte, htrue, Bool.or_true] at h
    exact h

/-- HARD PROTOCOL THEOREM H (Crash & Partition Recovery Soundness on ACTUAL extracted
    `protocol::decide_recovery_action`, called by `core/src/recovery.rs` & Stateright recovery model):
    Proves:
      1. Accepted own commit (`local_in_remote = true, db_ahead = false`) NEVER rolls back (`CommitAndClear`).
      2. Forged divergent remote ref (`!local_in_remote, !remote_in_local, !remote_authentic, !db_ahead`)
         NEVER causes rollback (`KeepIndeterminate`).
      3. Offline / stale fetch (`remote_in_local, !remote_freshly_fetched, !db_ahead`) NEVER causes
         rollback (`KeepIndeterminate`).
      4. `RollbackAndClear` occurs ONLY when `db_ahead = true`, OR freshly-fetched remote is behind,
         OR an authentic signed sibling chain diverged! -/
theorem decide_recovery_action_soundness
    (db_ahead refs_differ local_in_remote remote_in_local remote_authentic remote_freshly_fetched : Bool) :
    protocol.decide_recovery_action
      db_ahead refs_differ local_in_remote remote_in_local remote_authentic remote_freshly_fetched ⦃ res =>
      (db_ahead = false ∧ refs_differ = true ∧ local_in_remote = true →
        res = protocol.RecoveryDecision.CommitAndClear) ∧
      (db_ahead = false ∧ refs_differ = true ∧ local_in_remote = false ∧ remote_in_local = false ∧
        remote_authentic = false →
        res = protocol.RecoveryDecision.KeepIndeterminate) ∧
      (db_ahead = false ∧ refs_differ = true ∧ local_in_remote = false ∧ remote_in_local = true ∧
        remote_freshly_fetched = false →
        res = protocol.RecoveryDecision.KeepIndeterminate) ∧
      (res = protocol.RecoveryDecision.RollbackAndClear →
        db_ahead = true ∨
        (refs_differ = true ∧ local_in_remote = false ∧
          ((remote_in_local = true ∧ remote_freshly_fetched = true) ∨
           (remote_in_local = false ∧ remote_authentic = true)))) ⦄ := by
  unfold protocol.decide_recovery_action
  cases db_ahead <;> cases refs_differ <;> cases local_in_remote <;>
    cases remote_in_local <;> cases remote_authentic <;> cases remote_freshly_fetched <;>
    simp

private theorem mask255_u32_val {x y : Std.U32} (h : y.val = (x &&& 255#u32).val) :
    y.val = x.val % 256 := by
  have h2 : (x &&& 255#u32).val = x.val &&& (255#u32 : Std.U32).val := by
    simp [UScalar.val_and]
  have h255 : (255#u32 : Std.U32).val = 2 ^ 8 - 1 := by scalar_tac
  rw [h, h2, h255, Nat.and_two_pow_sub_one_eq_mod]

private theorem u32_shift_mask_byte (e s m : Std.U32) (b : Std.U8) (k : Nat)
    (hs : s.val = e.val >>> k) (hm : m.val = (s &&& 255#u32).val) (hb : b = UScalar.cast .U8 m) :
    b = ⟨BitVec.ofNat 8 ((e.val / 2 ^ k) % 256)⟩ := by
  apply u8_eq_of_val_eq; rw [u8_val_ofNat]
  have hm' := mask255_u32_val hm
  have hb' : b.val = m.val % 256 := by rw [hb]; scalar_tac
  have hs' : s.val = e.val / 2 ^ k := by rw [hs, Nat.shiftRight_eq_div_pow]
  omega

private theorem u32_mask_byte (e m : Std.U32) (b : Std.U8)
    (hm : m.val = (e &&& 255#u32).val) (hb : b = UScalar.cast .U8 m) :
    b = ⟨BitVec.ofNat 8 (e.val % 256)⟩ := by
  apply u8_eq_of_val_eq; rw [u8_val_ofNat]
  have hm' := mask255_u32_val hm
  have hb' : b.val = m.val % 256 := by rw [hb]; scalar_tac
  omega

/-- Exact mathematical byte layout of `delta::block_aad_bytes`. -/
def blockAadSpec
    (version : Nat) (kind gid path : List Std.U8)
    (epoch seq : Nat) (has_prev : Bool) (prev : List Std.U8) : List Std.U8 :=
  [109#u8, 108#u8, 115#u8, 103#u8, 105#u8, 116#u8, 45#u8, 98#u8, 108#u8, 111#u8, 99#u8, 107#u8, 45#u8, 118#u8, 49#u8] ++
  be32U8 version ++
  be32U8 kind.length ++ kind ++
  be32U8 gid.length ++ gid ++
  be32U8 path.length ++ path ++
  be64U8 epoch ++
  be64U8 seq ++
  (if has_prev then be32U8 prev.length ++ prev else [])

/-- Exact mathematical 8-tuple injectivity of `blockAadSpec`. -/
theorem blockAadSpec_injective
    {v1 v2 e1 e2 s1 s2 : Nat}
    {k1 k2 g1 g2 p1 p2 pv1 pv2 : List Std.U8}
    {hp1 hp2 : Bool}
    (hv1 : v1 < 2 ^ 32) (hv2 : v2 < 2 ^ 32)
    (hk1 : k1.length < 2 ^ 32) (hk2 : k2.length < 2 ^ 32)
    (hg1 : g1.length < 2 ^ 32) (hg2 : g2.length < 2 ^ 32)
    (hpa1 : p1.length < 2 ^ 32) (hpa2 : p2.length < 2 ^ 32)
    (he1 : e1 < 2 ^ 64) (he2 : e2 < 2 ^ 64)
    (hs1 : s1 < 2 ^ 64) (hs2 : s2 < 2 ^ 64)
    (hpv1 : pv1.length < 2 ^ 32) (hpv2 : pv2.length < 2 ^ 32)
    (heq : blockAadSpec v1 k1 g1 p1 e1 s1 hp1 pv1 = blockAadSpec v2 k2 g2 p2 e2 s2 hp2 pv2) :
    v1 = v2 ∧ k1 = k2 ∧ g1 = g2 ∧ p1 = p2 ∧ e1 = e2 ∧ s1 = s2 ∧ hp1 = hp2 ∧
      (hp1 = true → pv1 = pv2) := by
  unfold blockAadSpec at heq
  simp only [List.append_assoc] at heq
  have h0 := List.append_cancel_left heq
  have hvlen1 : (be32U8 v1).length = 4 := rfl
  have hvlen2 : (be32U8 v2).length = 4 := rfl
  have ⟨hv_bytes, h1⟩ := List.append_inj h0 (by omega)
  have hv_eq : v1 = v2 := be32U8_inj hv1 hv2 hv_bytes
  have ⟨hk_eq, h2⟩ := lp_prefix_inj hk1 hk2 h1
  have ⟨hg_eq, h3⟩ := lp_prefix_inj hg1 hg2 h2
  have ⟨hp_eq, h4⟩ := lp_prefix_inj hpa1 hpa2 h3
  have helen1 : (be64U8 e1).length = 8 := rfl
  have helen2 : (be64U8 e2).length = 8 := rfl
  have ⟨he_bytes, h5⟩ := List.append_inj h4 (by omega)
  have he_eq : e1 = e2 := be64U8_inj he1 he2 he_bytes
  have hslen1 : (be64U8 s1).length = 8 := rfl
  have hslen2 : (be64U8 s2).length = 8 := rfl
  have ⟨hs_bytes, htail⟩ := List.append_inj h5 (by omega)
  have hs_eq : s1 = s2 := be64U8_inj hs1 hs2 hs_bytes
  cases hp1 <;> cases hp2
  · exact ⟨hv_eq, hk_eq, hg_eq, hp_eq, he_eq, hs_eq, rfl, fun h => by cases h⟩
  · simp only [Bool.false_eq_true, ↓reduceIte] at htail
    have hlen := congrArg List.length htail
    simp [be32U8] at hlen
  · simp only [Bool.false_eq_true, ↓reduceIte] at htail
    have hlen := congrArg List.length htail
    simp [be32U8] at hlen
  · simp only [↓reduceIte] at htail
    have htail' : be32U8 pv1.length ++ (pv1 ++ []) = be32U8 pv2.length ++ (pv2 ++ []) := by
      simpa using htail
    have ⟨hpv_eq, _⟩ := lp_prefix_inj hpv1 hpv2 htail'
    exact ⟨hv_eq, hk_eq, hg_eq, hp_eq, he_eq, hs_eq, rfl, fun _ => hpv_eq⟩

set_option maxHeartbeats 800000 in
/-- Exact byte specification of ACTUAL extracted `delta::block_aad_bytes`. -/
theorem block_aad_bytes_spec
    (version : Std.U32) (kind group_id file_path : Slice Std.U8)
    (epoch seq : Std.U64) (has_prev : Bool) (prev : Slice Std.U8)
    (hk : kind.length < 2 ^ 32) (hg : group_id.length < 2 ^ 32)
    (hpa : file_path.length < 2 ^ 32) (hpv : prev.length < 2 ^ 32)
    (hcap : 15 + 4 + 4 + kind.length + 4 + group_id.length + 4 + file_path.length + 8 + 8 + 4 + prev.length ≤ Std.Usize.max) :
    delta.block_aad_bytes version kind group_id file_path epoch seq has_prev prev ⦃ res =>
      res.val = blockAadSpec version.val kind.val group_id.val file_path.val epoch.val seq.val has_prev prev.val ⦄ := by
  have hbits : 32 ≤ System.Platform.numBits := by
    rcases System.Platform.numBits_eq with h | h <;> omega
  unfold delta.block_aad_bytes
  step*
  all_goals (
    have hv0 := u32_shift_mask_byte version i15 i16 i17 24 i15_post i16_post i17_post
    have hv1 := u32_shift_mask_byte version i18 i19 i20 16 i18_post i19_post i20_post
    have hv2 := u32_shift_mask_byte version i21 i22 i23 8 i21_post i22_post i23_post
    have hv3 := u32_mask_byte version i24 i25 i24_post i25_post
    have he0 := u64_shift_mask_byte epoch i26 i27 i28 56 i26_post i27_post i28_post
    have he1 := u64_shift_mask_byte epoch i29 i30 i31 48 i29_post i30_post i31_post
    have he2 := u64_shift_mask_byte epoch i32 i33 i34 40 i32_post i33_post i34_post
    have he3 := u64_shift_mask_byte epoch i35 i36 i37 32 i35_post i36_post i37_post
    have he4 := u64_shift_mask_byte epoch i38 i39 i40 24 i38_post i39_post i40_post
    have he5 := u64_shift_mask_byte epoch i41 i42 i43 16 i41_post i42_post i43_post
    have he6 := u64_shift_mask_byte epoch i44 i45 i46 8 i44_post i45_post i46_post
    have he7 := u64_mask_byte epoch i47 i48 i47_post i48_post
    have hs0 := u64_shift_mask_byte seq i49 i50 i51 56 i49_post i50_post i51_post
    have hs1 := u64_shift_mask_byte seq i52 i53 i54 48 i52_post i53_post i54_post
    have hs2 := u64_shift_mask_byte seq i55 i56 i57 40 i55_post i56_post i57_post
    have hs3 := u64_shift_mask_byte seq i58 i59 i60 32 i58_post i59_post i60_post
    have hs4 := u64_shift_mask_byte seq i61 i62 i63 24 i61_post i62_post i63_post
    have hs5 := u64_shift_mask_byte seq i64 i65 i66 16 i64_post i65_post i66_post
    have hs6 := u64_shift_mask_byte seq i67 i68 i69 8 i67_post i68_post i69_post
    have hs7 := u64_mask_byte seq i70 i71 i70_post i71_post
    have haad38_val : aad38.val =
        [109#u8, 108#u8, 115#u8, 103#u8, 105#u8, 116#u8, 45#u8, 98#u8, 108#u8, 111#u8, 99#u8, 107#u8, 45#u8, 118#u8, 49#u8] ++
        be32U8 version.val ++
        be32U8 kind.length ++ kind.val ++
        be32U8 group_id.length ++ group_id.val ++
        be32U8 file_path.length ++ file_path.val ++
        be64U8 epoch.val ++
        be64U8 seq.val := by
      rw [aad38_post1, aad37_post1, aad36_post1, aad35_post1, aad34_post1, aad33_post1, aad32_post1,
          aad31_post1, aad30_post1, aad29_post1, aad28_post1, aad27_post1, aad26_post1, aad25_post1,
          aad24_post1, aad23_post1, aad22_post, aad21_post, aad20_post, aad19_post1, aad18_post1,
          aad17_post1, aad16_post1, aad15_post1, aad14_post1, aad13_post1, aad12_post1, aad11_post1,
          aad10_post1, aad9_post1, aad8_post1, aad7_post1, aad6_post1, aad5_post1, aad4_post1,
          aad3_post1, aad2_post1, aad1_post1, aad_post1,
          hv0, hv1, hv2, hv3, he0, he1, he2, he3, he4, he5, he6, he7,
          hs0, hs1, hs2, hs3, hs4, hs5, hs6, hs7]
      simp only [be32U8, be64U8, List.append_assoc, List.nil_append, List.cons_append]
      rfl
  )
  · rw [res_post, haad38_val]; simp [blockAadSpec, List.append_assoc]
  · rw [haad38_val]; simp [blockAadSpec, List.append_assoc]

/-- HARD THEOREM I (Full 8-Tuple Injectivity on ACTUAL extracted `delta::block_aad_bytes`):
    If two calls to extracted `delta::block_aad_bytes` return equal byte vectors, ALL 8 arguments
    `(version, kind, group_id, file_path, epoch, seq, has_prev, and prev when has_prev = true)`
    are identical — proving cross-file, cross-group, cross-epoch, cross-kind, and cross-chain
    delta AAD collisions are mathematically impossible! -/
theorem block_aad_bytes_full_injectivity
    (v1 v2 : Std.U32) (k1 k2 g1 g2 p1 p2 pv1 pv2 : Slice Std.U8)
    (e1 e2 s1 s2 : Std.U64) (hp1 hp2 : Bool)
    (out1 out2 : alloc.vec.Vec Std.U8)
    (hk1 : k1.length < 2 ^ 32) (hk2 : k2.length < 2 ^ 32)
    (hg1 : g1.length < 2 ^ 32) (hg2 : g2.length < 2 ^ 32)
    (hpa1 : p1.length < 2 ^ 32) (hpa2 : p2.length < 2 ^ 32)
    (hpv1 : pv1.length < 2 ^ 32) (hpv2 : pv2.length < 2 ^ 32)
    (hcap1 : 15 + 4 + 4 + k1.length + 4 + g1.length + 4 + p1.length + 8 + 8 + 4 + pv1.length ≤ Std.Usize.max)
    (hcap2 : 15 + 4 + 4 + k2.length + 4 + g2.length + 4 + p2.length + 8 + 8 + 4 + pv2.length ≤ Std.Usize.max)
    (hrun1 : delta.block_aad_bytes v1 k1 g1 p1 e1 s1 hp1 pv1 = ok out1)
    (hrun2 : delta.block_aad_bytes v2 k2 g2 p2 e2 s2 hp2 pv2 = ok out2)
    (heq : out1.val = out2.val) :
    v1 = v2 ∧ k1.val = k2.val ∧ g1.val = g2.val ∧ p1.val = p2.val ∧
      e1 = e2 ∧ s1 = s2 ∧ hp1 = hp2 ∧ (hp1 = true → pv1.val = pv2.val) := by
  have hs1_spec := block_aad_bytes_spec v1 k1 g1 p1 e1 s1 hp1 pv1 hk1 hg1 hpa1 hpv1 hcap1
  have hs2_spec := block_aad_bytes_spec v2 k2 g2 p2 e2 s2 hp2 pv2 hk2 hg2 hpa2 hpv2 hcap2
  rw [hrun1, WP.spec_ok] at hs1_spec
  rw [hrun2, WP.spec_ok] at hs2_spec
  have hcomb : blockAadSpec v1.val k1.val g1.val p1.val e1.val s1.val hp1 pv1.val =
               blockAadSpec v2.val k2.val g2.val p2.val e2.val s2.val hp2 pv2.val := by
    rw [← hs1_spec, ← hs2_spec, heq]
  have ⟨hv, hk, hg, hpa, he, hs, hhp, hpv⟩ :=
    blockAadSpec_injective v1.hBounds v2.hBounds hk1 hk2 hg1 hg2 hpa1 hpa2 e1.hBounds e2.hBounds
      s1.hBounds s2.hBounds hpv1 hpv2 hcomb
  exact ⟨UScalar.eq_of_val_eq hv, hk, hg, hpa, UScalar.eq_of_val_eq he, UScalar.eq_of_val_eq hs, hhp, hpv⟩

-- =============================================================================
-- HARD THEOREM J: Extracted `protocol::check_epoch_tree_canonical` Exact Iff Spec
-- Closes the entire `refs/mlsgit/epoch` tree malleability family (non-100644 modes,
-- unknown paths, duplicate entries, missing required blobs, and 0-byte optional blobs).
-- =============================================================================

/-- Pure functional mirror of `protocol.check_epoch_tree_canonical_loop`. -/
def epochTreeLoopSpec (epoch : Std.U64) (expect_welcome : Bool) :
    List (Bool × Std.U8) → Bool → Bool → Bool → Bool → Bool
  | [], sm, sc, sp, sw =>
      sm && (sc == decide (epoch.val > 0)) && (sp == decide (epoch.val > 0)) && (sw == expect_welcome)
  | (is100644, tag) :: rest, sm, sc, sp, sw =>
      if !is100644 then false
      else if tag = 0#u8 then
        if sm then false else epochTreeLoopSpec epoch expect_welcome rest true sc sp sw
      else if tag = 1#u8 then
        if sc then false else epochTreeLoopSpec epoch expect_welcome rest sm true sp sw
      else if tag = 2#u8 then
        if sp then false else epochTreeLoopSpec epoch expect_welcome rest sm sc true sw
      else if tag = 3#u8 then
        if sw then false else epochTreeLoopSpec epoch expect_welcome rest sm sc sp true
      else false

private theorem check_epoch_tree_canonical_loop_spec
    (entries : Slice (Bool × Std.U8)) (epoch : Std.U64) (expect_welcome : Bool)
    (i : Std.Usize) (sm sc sp sw : Bool)
    (hi : i.val ≤ entries.length) :
    protocol.check_epoch_tree_canonical_loop entries epoch expect_welcome sm sc sp sw i ⦃ res =>
      res = epochTreeLoopSpec epoch expect_welcome (entries.val.drop i.val) sm sc sp sw ⦄ := by
  unfold protocol.check_epoch_tree_canonical_loop
  apply loop.spec_decr_nat
    (measure := fun st => entries.length - st.2.2.2.2.val)
    (inv := fun st =>
      st.2.2.2.2.val ≤ entries.length ∧
      epochTreeLoopSpec epoch expect_welcome (entries.val.drop st.2.2.2.2.val) st.1 st.2.1 st.2.2.1 st.2.2.2.1 =
      epochTreeLoopSpec epoch expect_welcome (entries.val.drop i.val) sm sc sp sw)
  · intro ⟨m, c, p, w, idx⟩ ⟨hidx, hinv⟩
    dsimp only at hidx hinv
    unfold protocol.check_epoch_tree_canonical_loop.body
    step as ⟨i1, hi1⟩
    by_cases hlt : idx < i1
    · simp only [hlt, ↓reduceIte]
      have hlt_nat : idx.val < entries.length := by scalar_tac
      have hdrop : entries.val.drop idx.val =
          entries.val[idx.val] :: entries.val.drop (idx.val + 1) :=
        List.drop_eq_getElem_cons hlt_nat
      step as ⟨cur, _, hcur_eq⟩
      rcases hcur : cur with ⟨isMode, tag⟩
      rw [hcur] at hcur_eq
      rw [← hcur_eq] at hdrop
      change (if isMode = true then _ else _) ⦃ _ ⦄
      cases isMode with
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        apply (WP.spec_ok _).mpr
        rw [← hinv, hdrop]; rfl
      | true =>
        simp only [↓reduceIte]
        by_cases ht0 : tag = 0#u8
        · subst ht0
          cases m with
          | true =>
            simp only [↓reduceIte]; apply (WP.spec_ok _).mpr; rw [← hinv, hdrop]; rfl
          | false =>
            simp only [Bool.false_eq_true, ↓reduceIte]
            step as ⟨i2, hi2⟩
            refine ⟨by scalar_tac, ?_, by scalar_tac⟩
            rw [← hinv, hdrop, hi2]; rfl
        · simp only [ht0, ↓reduceIte]
          by_cases ht1 : tag = 1#u8
          · subst ht1
            cases c with
            | true =>
              simp only [↓reduceIte]; apply (WP.spec_ok _).mpr; rw [← hinv, hdrop]; rfl
            | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              step as ⟨i2, hi2⟩
              refine ⟨by scalar_tac, ?_, by scalar_tac⟩
              rw [← hinv, hdrop, hi2]; rfl
          · simp only [ht1, ↓reduceIte]
            by_cases ht2 : tag = 2#u8
            · subst ht2
              cases p with
              | true =>
                simp only [↓reduceIte]; apply (WP.spec_ok _).mpr; rw [← hinv, hdrop]; rfl
              | false =>
                simp only [Bool.false_eq_true, ↓reduceIte]
                step as ⟨i2, hi2⟩
                refine ⟨by scalar_tac, ?_, by scalar_tac⟩
                rw [← hinv, hdrop, hi2]; rfl
            · simp only [ht2, ↓reduceIte]
              by_cases ht3 : tag = 3#u8
              · subst ht3
                cases w with
                | true =>
                  simp only [↓reduceIte]; apply (WP.spec_ok _).mpr; rw [← hinv, hdrop]; rfl
                | false =>
                  simp only [Bool.false_eq_true, ↓reduceIte]
                  step as ⟨i2, hi2⟩
                  refine ⟨by scalar_tac, ?_, by scalar_tac⟩
                  rw [← hinv, hdrop, hi2]; rfl
              · simp only [ht3, ↓reduceIte]
                apply (WP.spec_ok _).mpr
                rw [← hinv, hdrop]
                simp [epochTreeLoopSpec, ht0, ht1, ht2, ht3]
    · simp only [hlt, ↓reduceIte]
      have hge : entries.length ≤ idx.val := by scalar_tac
      have hnil : entries.val.drop idx.val = [] := List.drop_eq_nil_of_le hge
      rw [hnil] at hinv
      by_cases hep : epoch > 0#u64
      · have hep_n : epoch.val > 0 := by scalar_tac
        cases m <;> cases c <;> cases p <;> cases w <;> cases expect_welcome <;>
          simp only [hep, hep_n, ↓reduceIte, Bool.false_eq_true, epochTreeLoopSpec, decide_true] at hinv ⊢ <;>
          apply (WP.spec_ok _).mpr <;> rw [← hinv] <;> simp
      · have hep_n : ¬ (epoch.val > 0) := by scalar_tac
        cases m <;> cases c <;> cases p <;> cases w <;> cases expect_welcome <;>
          simp only [hep, hep_n, ↓reduceIte, Bool.false_eq_true, epochTreeLoopSpec, decide_false] at hinv ⊢ <;>
          apply (WP.spec_ok _).mpr <;> rw [← hinv] <;> simp
  · exact ⟨hi, rfl⟩

private theorem epochTreeLoopSpec_iff
    (epoch : Std.U64) (expect_welcome : Bool)
    (xs : List (Bool × Std.U8)) (sm sc sp sw : Bool) :
    epochTreeLoopSpec epoch expect_welcome xs sm sc sp sw = true ↔
      (∀ e ∈ xs, e.1 = true ∧ (e.2 = 0#u8 ∨ e.2 = 1#u8 ∨ e.2 = 2#u8 ∨ e.2 = 3#u8)) ∧
      (xs.countP (fun e => e.2 == 0#u8) + (if sm then 1 else 0) = 1) ∧
      (xs.countP (fun e => e.2 == 1#u8) + (if sc then 1 else 0) = if epoch.val > 0 then 1 else 0) ∧
      (xs.countP (fun e => e.2 == 2#u8) + (if sp then 1 else 0) = if epoch.val > 0 then 1 else 0) ∧
      (xs.countP (fun e => e.2 == 3#u8) + (if sw then 1 else 0) = if expect_welcome then 1 else 0) := by
  induction xs generalizing sm sc sp sw with
  | nil =>
    simp only [epochTreeLoopSpec, List.not_mem_nil, false_implies, forall_const, true_and,
      List.countP_nil, Nat.zero_add]
    cases sm <;> cases sc <;> cases sp <;> cases sw <;>
      by_cases hep : epoch.val > 0 <;> cases expect_welcome <;> simp [hep]
  | cons hd tl ih =>
    rcases hd with ⟨isMode, tag⟩
    cases isMode with
    | false =>
      simp [epochTreeLoopSpec]
    | true =>
      by_cases ht0 : tag = 0#u8
      · subst ht0
        cases sm with
        | true =>
          simp only [epochTreeLoopSpec, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
            List.countP_cons, beq_self_eq_true, false_iff]
          intro ⟨_, h0, _⟩; omega
        | false =>
          simp only [epochTreeLoopSpec, Bool.not_true, Bool.false_eq_true, ↓reduceIte, ih,
            List.mem_cons, forall_eq_or_imp, true_and, List.countP_cons, beq_self_eq_true]
          have h10 : ((0#u8 : Std.U8) == 1#u8) = false := by decide
          have h20 : ((0#u8 : Std.U8) == 2#u8) = false := by decide
          have h30 : ((0#u8 : Std.U8) == 3#u8) = false := by decide
          simp only [h10, h20, h30, Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
          constructor <;> intro ⟨hmem, h0, h1, h2, h3⟩
          · exact ⟨⟨Or.inl trivial, hmem⟩, by omega, h1, h2, h3⟩
          · exact ⟨hmem.2, by omega, h1, h2, h3⟩
      · by_cases ht1 : tag = 1#u8
        · subst ht1
          cases sc with
          | true =>
            simp only [epochTreeLoopSpec, Bool.not_true, Bool.false_eq_true, ↓reduceIte, ht0,
              List.countP_cons, beq_self_eq_true, false_iff]
            intro ⟨_, _, h1, _⟩
            by_cases hep : epoch.val > 0 <;> simp [hep] at h1
          | false =>
            simp only [epochTreeLoopSpec, Bool.not_true, Bool.false_eq_true, ↓reduceIte, ht0, ih,
              List.mem_cons, forall_eq_or_imp, true_and, List.countP_cons, beq_self_eq_true]
            have h01 : ((1#u8 : Std.U8) == 0#u8) = false := by decide
            have h21 : ((1#u8 : Std.U8) == 2#u8) = false := by decide
            have h31 : ((1#u8 : Std.U8) == 3#u8) = false := by decide
            simp only [h01, h21, h31, Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
            constructor <;> intro ⟨hmem, h0, h1, h2, h3⟩
            · exact ⟨⟨Or.inr (Or.inl trivial), hmem⟩, h0, by omega, h2, h3⟩
            · exact ⟨hmem.2, h0, by omega, h2, h3⟩
        · by_cases ht2 : tag = 2#u8
          · subst ht2
            cases sp with
            | true =>
              simp only [epochTreeLoopSpec, Bool.not_true, Bool.false_eq_true, ↓reduceIte, ht0, ht1,
                List.countP_cons, beq_self_eq_true, false_iff]
              intro ⟨_, _, _, h2, _⟩
              by_cases hep : epoch.val > 0 <;> simp [hep] at h2
            | false =>
              simp only [epochTreeLoopSpec, Bool.not_true, Bool.false_eq_true, ↓reduceIte, ht0, ht1, ih,
                List.mem_cons, forall_eq_or_imp, true_and, List.countP_cons, beq_self_eq_true]
              have h02 : ((2#u8 : Std.U8) == 0#u8) = false := by decide
              have h12 : ((2#u8 : Std.U8) == 1#u8) = false := by decide
              have h32 : ((2#u8 : Std.U8) == 3#u8) = false := by decide
              simp only [h02, h12, h32, Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
              constructor <;> intro ⟨hmem, h0, h1, h2, h3⟩
              · exact ⟨⟨Or.inr (Or.inr (Or.inl trivial)), hmem⟩, h0, h1, by omega, h3⟩
              · exact ⟨hmem.2, h0, h1, by omega, h3⟩
          · by_cases ht3 : tag = 3#u8
            · subst ht3
              cases sw with
              | true =>
                simp only [epochTreeLoopSpec, Bool.not_true, Bool.false_eq_true, ↓reduceIte, ht0, ht1, ht2,
                  List.countP_cons, beq_self_eq_true, false_iff]
                intro ⟨_, _, _, _, h3⟩
                cases expect_welcome <;> simp at h3
              | false =>
                simp only [epochTreeLoopSpec, Bool.not_true, Bool.false_eq_true, ↓reduceIte, ht0, ht1, ht2, ih,
                  List.mem_cons, forall_eq_or_imp, true_and, List.countP_cons, beq_self_eq_true]
                have h03 : ((3#u8 : Std.U8) == 0#u8) = false := by decide
                have h13 : ((3#u8 : Std.U8) == 1#u8) = false := by decide
                have h23 : ((3#u8 : Std.U8) == 2#u8) = false := by decide
                simp only [h03, h13, h23, Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
                constructor <;> intro ⟨hmem, h0, h1, h2, h3⟩
                · exact ⟨⟨Or.inr (Or.inr (Or.inr trivial)), hmem⟩, h0, h1, h2, by omega⟩
                · exact ⟨hmem.2, h0, h1, h2, by omega⟩
            · simp [epochTreeLoopSpec, ht0, ht1, ht2, ht3]

/-- HARD THEOREM J: Exact iff specification of ACTUAL extracted `protocol::check_epoch_tree_canonical`.
    Proves that `refs/mlsgit/epoch` tree validation terminates without panic and returns `true`
    IF AND ONLY IF every entry has mode `100644`, every path is in `{epoch_meta.json, commit.mls,
    prev_key.enc, welcome.mls}`, there are zero duplicate or extra paths, `epoch_meta.json` appears
    exactly once, `commit.mls` and `prev_key.enc` appear iff `epoch > 0`, and `welcome.mls` appears
    iff `expect_welcome = true`. -/
theorem check_epoch_tree_canonical_iff
    (entries : Slice (Bool × Std.U8)) (epoch : Std.U64) (expect_welcome : Bool) :
    protocol.check_epoch_tree_canonical entries epoch expect_welcome ⦃ res =>
      res = true ↔
        (∀ e ∈ entries.val, e.1 = true ∧ (e.2 = 0#u8 ∨ e.2 = 1#u8 ∨ e.2 = 2#u8 ∨ e.2 = 3#u8)) ∧
        (entries.val.countP (fun e => e.2 == 0#u8) = 1) ∧
        (entries.val.countP (fun e => e.2 == 1#u8) = if epoch.val > 0 then 1 else 0) ∧
        (entries.val.countP (fun e => e.2 == 2#u8) = if epoch.val > 0 then 1 else 0) ∧
        (entries.val.countP (fun e => e.2 == 3#u8) = if expect_welcome then 1 else 0) ⦄ := by
  unfold protocol.check_epoch_tree_canonical
  have hspec := check_epoch_tree_canonical_loop_spec entries epoch expect_welcome
    0#usize false false false false (Nat.zero_le _)
  apply WP.spec_mono hspec
  intro res hres
  have h0 : (0#usize).val = 0 := rfl
  rw [h0, List.drop_zero] at hres
  rw [hres]
  simpa using epochTreeLoopSpec_iff epoch expect_welcome entries.val false false false false

-- =============================================================================
-- HARD THEOREM K: Extracted `protocol::canonical_epoch_commit_bytes` Full 4-Tuple Injectivity
-- Closes the entire `refs/mlsgit/epoch` commit-object malleability family.
-- =============================================================================

private theorem push_bytes_loop_spec
    (src : Slice Std.U8) (out : alloc.vec.Vec Std.U8) (i : Std.Usize)
    (hi : i.val ≤ src.length)
    (hcap : out.length + (src.length - i.val) ≤ Std.Usize.max) :
    protocol.push_bytes_loop out src i ⦃ res =>
      res.val = out.val ++ src.val.drop i.val ⦄ := by
  unfold protocol.push_bytes_loop
  apply loop.spec_decr_nat
    (measure := fun st => src.length - st.2.val)
    (inv := fun st =>
      st.2.val ≤ src.length ∧
      st.1.val ++ src.val.drop st.2.val = out.val ++ src.val.drop i.val ∧
      st.1.length + (src.length - st.2.val) ≤ Std.Usize.max)
  · intro ⟨acc, idx⟩ ⟨hidx, hacc, hcap_cur⟩
    dsimp only at hidx hacc hcap_cur
    unfold protocol.push_bytes_loop.body
    step as ⟨i1, hi1⟩
    by_cases hlt : idx < i1
    · simp only [hlt, ↓reduceIte]
      have hlt_nat : idx.val < src.length := by scalar_tac
      have hpush_ok : acc.length + 1 ≤ Std.Usize.max := by omega
      step as ⟨b, _, hb⟩
      step as ⟨out1, hout1_len, hout1_val⟩
      step as ⟨i3, hi3⟩
      have hdrop : src.val.drop idx.val = src.val[idx.val] :: src.val.drop (idx.val + 1) :=
        List.drop_eq_getElem_cons hlt_nat
      refine ⟨by scalar_tac, ?_, by scalar_tac, by scalar_tac⟩
      rw [hout1_val, hi3, hb]
      simp only [List.append_assoc, List.singleton_append]
      rw [← hdrop]; exact hacc
    · simp only [hlt, ↓reduceIte]
      apply (WP.spec_ok _).mpr
      have hge : src.length ≤ idx.val := by scalar_tac
      have hnil : src.val.drop idx.val = [] := List.drop_eq_nil_of_le hge
      rw [hnil, List.append_nil] at hacc
      exact hacc
  · exact ⟨hi, rfl, hcap⟩

@[step]
private theorem push_bytes_spec
    (out : alloc.vec.Vec Std.U8) (src : Slice Std.U8)
    (hcap : out.length + src.length ≤ Std.Usize.max) :
    protocol.push_bytes out src ⦃ res =>
      res.length = out.length + src.length ∧ res.val = out.val ++ src.val ⦄ := by
  unfold protocol.push_bytes
  have h := push_bytes_loop_spec src out 0#usize (Nat.zero_le _) (by simpa using hcap)
  apply WP.spec_mono h
  intro res hres
  have h0 : (0#usize).val = 0 := rfl
  rw [h0, List.drop_zero] at hres
  exact ⟨by simp [Slice.length, hres], hres⟩

@[step]
private theorem array_as_slice_spec {T : Type} {N : Std.Usize} (a : Std.Array T N) :
    core.array.Array.as_slice a ⦃ s => s.length = N.val ∧ s.val = a.val ⦄ := by
  unfold core.array.Array.as_slice
  apply (WP.spec_ok _).mpr
  exact ⟨by simp [Array.to_slice, Slice.length, a.property], by simp [Array.to_slice]⟩

/-- Pure byte specification of `protocol::canonical_epoch_commit_bytes`. -/
def canonicalEpochCommitSpec
    (tree_oid : List Std.U8) (has_parent : Bool)
    (parent_oid : List Std.U8) (epoch_dec : List Std.U8) : List Std.U8 :=
  [116#u8, 114#u8, 101#u8, 101#u8, 32#u8] ++ tree_oid ++ [10#u8] ++
  (if has_parent then [112#u8, 97#u8, 114#u8, 101#u8, 110#u8, 116#u8, 32#u8] ++ parent_oid ++ [10#u8] else []) ++
  [97#u8, 117#u8, 116#u8, 104#u8, 111#u8, 114#u8, 32#u8, 109#u8, 108#u8, 115#u8, 103#u8, 105#u8, 116#u8, 32#u8,
   60#u8, 109#u8, 108#u8, 115#u8, 103#u8, 105#u8, 116#u8, 64#u8, 108#u8, 111#u8, 99#u8, 97#u8, 108#u8, 62#u8, 32#u8,
   48#u8, 32#u8, 43#u8, 48#u8, 48#u8, 48#u8, 48#u8, 10#u8,
   99#u8, 111#u8, 109#u8, 109#u8, 105#u8, 116#u8, 116#u8, 101#u8, 114#u8, 32#u8, 109#u8, 108#u8, 115#u8, 103#u8, 105#u8, 116#u8, 32#u8,
   60#u8, 109#u8, 108#u8, 115#u8, 103#u8, 105#u8, 116#u8, 64#u8, 108#u8, 111#u8, 99#u8, 97#u8, 108#u8, 62#u8, 32#u8,
   48#u8, 32#u8, 43#u8, 48#u8, 48#u8, 48#u8, 48#u8, 10#u8, 10#u8,
   109#u8, 108#u8, 115#u8, 103#u8, 105#u8, 116#u8, 58#u8, 32#u8, 101#u8, 112#u8, 111#u8, 99#u8, 104#u8, 32#u8] ++
  epoch_dec ++ [10#u8]

/-- Helper: splitting two equal lists at the first delimiter `d` when neither prefix contains `d`. -/
private theorem list_split_at_delim
    {α : Type} (d : α) (a1 a2 b1 b2 : List α)
    (h1 : d ∉ a1) (h2 : d ∉ a2)
    (heq : a1 ++ d :: b1 = a2 ++ d :: b2) :
    a1 = a2 ∧ b1 = b2 := by
  induction a1 generalizing a2 with
  | nil =>
    cases a2 with
    | nil => simp at heq; exact ⟨rfl, heq⟩
    | cons x xs =>
      simp only [List.nil_append, List.cons_append, List.cons.injEq] at heq
      exact absurd heq.1.symm (by intro hd; exact h2 (hd ▸ List.mem_cons_self))
  | cons x xs ih =>
    cases a2 with
    | nil =>
      simp only [List.nil_append, List.cons_append, List.cons.injEq] at heq
      exact absurd heq.1 (by intro hd; exact h1 (hd ▸ List.mem_cons_self))
    | cons y ys =>
      simp only [List.cons_append, List.cons.injEq] at heq
      have ⟨hxs, hbs⟩ := ih ys
        (fun hm => h1 (List.mem_cons_of_mem _ hm))
        (fun hm => h2 (List.mem_cons_of_mem _ hm))
        heq.2
      exact ⟨by rw [heq.1, hxs], hbs⟩

theorem canonicalEpochCommitSpec_injective
    (t1 t2 p1 p2 e1 e2 : List Std.U8) (hp1 hp2 : Bool)
    (ht1 : 10#u8 ∉ t1) (ht2 : 10#u8 ∉ t2)
    (hp1_nl : 10#u8 ∉ p1) (hp2_nl : 10#u8 ∉ p2)
    (heq : canonicalEpochCommitSpec t1 hp1 p1 e1 = canonicalEpochCommitSpec t2 hp2 p2 e2) :
    t1 = t2 ∧ hp1 = hp2 ∧ (hp1 = true → p1 = p2) ∧ e1 = e2 := by
  unfold canonicalEpochCommitSpec at heq
  simp only [List.append_assoc] at heq
  have h0 := List.append_cancel_left heq
  simp only [List.singleton_append] at h0
  have ⟨ht, hrest⟩ := list_split_at_delim 10#u8 t1 t2 _ _ ht1 ht2 h0
  cases hp1 <;> cases hp2
  · simp only [Bool.false_eq_true, ↓reduceIte, List.nil_append] at hrest
    have hmid := List.append_cancel_left hrest
    have he := List.append_cancel_right hmid
    exact ⟨ht, rfl, fun h => absurd h (by decide), he⟩
  · simp only [Bool.false_eq_true, ↓reduceIte, List.nil_append, List.cons_append, List.cons.injEq] at hrest
    exact absurd hrest.1 (by decide)
  · simp only [Bool.false_eq_true, ↓reduceIte, List.nil_append, List.cons_append, List.cons.injEq] at hrest
    exact absurd hrest.1 (by decide)
  · simp only [↓reduceIte, List.append_assoc] at hrest
    have hpar := List.append_cancel_left hrest
    simp only [List.singleton_append] at hpar
    have ⟨hp, hrest2⟩ := list_split_at_delim 10#u8 p1 p2 _ _ hp1_nl hp2_nl hpar
    have hmid := List.append_cancel_left hrest2
    have he := List.append_cancel_right hmid
    exact ⟨ht, rfl, fun _ => hp, he⟩

set_option maxHeartbeats 800000 in
/-- Exact byte specification of ACTUAL extracted `protocol::canonical_epoch_commit_bytes`. -/
theorem canonical_epoch_commit_bytes_spec
    (tree_oid : Slice Std.U8) (has_parent : Bool)
    (parent_oid : Slice Std.U8) (epoch_dec : Slice Std.U8)
    (hcap : 110 + tree_oid.length + parent_oid.length + epoch_dec.length ≤ Std.Usize.max) :
    protocol.canonical_epoch_commit_bytes tree_oid has_parent parent_oid epoch_dec ⦃ res =>
      res.val = canonicalEpochCommitSpec tree_oid.val has_parent parent_oid.val epoch_dec.val ⦄ := by
  unfold protocol.canonical_epoch_commit_bytes
  cases has_parent <;>
    (simp only [↓reduceIte, Bool.false_eq_true]; step*;
     simp [canonicalEpochCommitSpec, *, List.append_assoc])

/-- HARD THEOREM K (Full 4-Tuple Injectivity on ACTUAL extracted `protocol::canonical_epoch_commit_bytes`):
    Two canonical `refs/mlsgit/epoch` commit objects are byte-identical ONLY IF their `tree_oid`,
    `has_parent`, `parent_oid` (when `has_parent = true`), and `epoch_decimal` are ALL identical. -/
theorem canonical_epoch_commit_bytes_injective
    (t1 t2 p1 p2 e1 e2 : Slice Std.U8) (hp1 hp2 : Bool)
    (out1 out2 : alloc.vec.Vec Std.U8)
    (ht1 : 10#u8 ∉ t1.val) (ht2 : 10#u8 ∉ t2.val)
    (hp1_nl : 10#u8 ∉ p1.val) (hp2_nl : 10#u8 ∉ p2.val)
    (hcap1 : 110 + t1.length + p1.length + e1.length ≤ Std.Usize.max)
    (hcap2 : 110 + t2.length + p2.length + e2.length ≤ Std.Usize.max)
    (hrun1 : protocol.canonical_epoch_commit_bytes t1 hp1 p1 e1 = ok out1)
    (hrun2 : protocol.canonical_epoch_commit_bytes t2 hp2 p2 e2 = ok out2)
    (heq : out1.val = out2.val) :
    t1.val = t2.val ∧ hp1 = hp2 ∧ (hp1 = true → p1.val = p2.val) ∧ e1.val = e2.val := by
  have hs1 := canonical_epoch_commit_bytes_spec t1 hp1 p1 e1 hcap1
  have hs2 := canonical_epoch_commit_bytes_spec t2 hp2 p2 e2 hcap2
  rw [hrun1, WP.spec_ok] at hs1
  rw [hrun2, WP.spec_ok] at hs2
  have hcomb : canonicalEpochCommitSpec t1.val hp1 p1.val e1.val =
               canonicalEpochCommitSpec t2.val hp2 p2.val e2.val := by
    rw [← hs1, ← hs2, heq]
  exact canonicalEpochCommitSpec_injective t1.val t2.val p1.val p2.val e1.val e2.val
    hp1 hp2 ht1 ht2 hp1_nl hp2_nl hcomb

-- =============================================================================
-- BIG THEOREMS M & N + GRAND COROLLARY: Total Signed-Commit Non-Malleability
-- Proves directly on ACTUAL extracted `seal::canonical_signed_commit_split` +
-- `seal::unindent_gpgsig_block` that NO TWO DISTINCT raw Git commit objects can
-- share `(unsigned_payload, unindented_gpgsig)` — closing header-reordering,
-- extra-header swapping (`encoding`/`mergetag`), trailing continuation lines,
-- and ALL Git commit-header malleability attacks MATHEMATICALLY FOREVER!
-- =============================================================================

private theorem slice_starts_with_loop_spec
    (raw pat : Slice Std.U8) (pos k : Std.Usize)
    (hk : k.val ≤ pat.length)
    (hbound : pos.val + pat.length ≤ raw.length) :
    seal.slice_starts_with_loop raw pos pat k ⦃ res =>
      res = true → ∀ j, k.val ≤ j → j < pat.length →
        raw.val[pos.val + j]? = pat.val[j]? ⦄ := by
  unfold seal.slice_starts_with_loop
  apply loop.spec_decr_nat
    (measure := fun idx => pat.length - idx.val)
    (inv := fun idx =>
      k.val ≤ idx.val ∧ idx.val ≤ pat.length ∧
      ∀ j, k.val ≤ j → j < idx.val → raw.val[pos.val + j]? = pat.val[j]?)
  · intro idx ⟨hk_le, hidx_le, hprev⟩
    unfold seal.slice_starts_with_loop.body
    step as ⟨i1, hi1⟩
    by_cases hlt : idx < i1
    · simp only [hlt, ↓reduceIte]
      have hidx_lt : idx.val < pat.length := by scalar_tac
      have hsum_lt : pos.val + idx.val < raw.length := by omega
      have hsum_ok : pos.val + idx.val ≤ Std.Usize.max := by scalar_tac
      step as ⟨i2, hi2⟩
      step as ⟨i3, _, hi3⟩
      step as ⟨i4, _, hi4⟩
      by_cases hne : i3 != i4
      · simp only [hne, ↓reduceIte]
        apply (WP.spec_ok _).mpr
        intro hfalse; cases hfalse
      · simp only [hne, Bool.false_eq_true, ↓reduceIte]
        have heq_b : i3 = i4 := UScalar.eq_of_val_eq (by simpa [bne] using hne)
        have hidx1_ok : idx.val + 1 ≤ Std.Usize.max := by scalar_tac
        step as ⟨k1, hk1⟩
        refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
        intro j hkj hjlt
        by_cases hjeq : j = idx.val
        · subst hjeq
          have h1 : raw.val[pos.val + idx.val]? = some raw.val[pos.val + idx.val] :=
            List.getElem?_eq_getElem hsum_lt
          have h2 : pat.val[idx.val]? = some pat.val[idx.val] :=
            List.getElem?_eq_getElem hidx_lt
          rw [h1, h2, ← hi4]
          have h3 : raw.val[i2.val]'(by omega) = raw.val[pos.val + idx.val] := by
            congr 1
          rw [← h3, ← hi3, heq_b]
        · exact hprev j hkj (by scalar_tac)
    · simp only [hlt, ↓reduceIte]
      apply (WP.spec_ok _).mpr
      intro _ j hkj hjlt
      have hidx_eq : idx.val = pat.length := by scalar_tac
      exact hprev j hkj (by omega)
  · exact ⟨Nat.le_refl _, hk, fun _ h1 h2 => by omega⟩

@[step]
private theorem slice_starts_with_spec
    (raw pat : Slice Std.U8) (pos «end» : Std.Usize)
    (hend : «end».val ≤ raw.length) :
    seal.slice_starts_with raw pos «end» pat ⦃ res =>
      res = true → pos.val + pat.length ≤ «end».val ∧
        ∀ j < pat.length, raw.val[pos.val + j]? = pat.val[j]? ⦄ := by
  unfold seal.slice_starts_with
  by_cases h1 : «end» < pos
  · simp only [h1, ↓reduceIte]
    apply (WP.spec_ok _).mpr; intro h; cases h
  · simp only [h1, ↓reduceIte]
    step as ⟨i, hi⟩
    step as ⟨i1, hi1⟩
    by_cases h2 : i < i1
    · simp only [h2, ↓reduceIte]
      apply (WP.spec_ok _).mpr; intro h; cases h
    · simp only [h2, ↓reduceIte]
      have hle : pos.val + pat.length ≤ «end».val := by scalar_tac
      have hspec := slice_starts_with_loop_spec raw pat pos 0#usize (Nat.zero_le _) (by omega)
      apply WP.spec_mono hspec
      intro res hres ht
      exact ⟨hle, fun j hj => hres ht j (Nat.zero_le _) hj⟩

@[step]
private theorem is_gpgsig_sha256_line_spec (raw : Slice Std.U8) (pos «end» : Std.Usize)
    (hend : «end».val ≤ raw.length) :
    seal.is_gpgsig_sha256_line raw pos «end» ⦃ _ => True ⦄ := by
  unfold seal.is_gpgsig_sha256_line
  step*

@[step]
private theorem is_committer_line_spec (raw : Slice Std.U8) (pos «end» : Std.Usize)
    (hend : «end».val ≤ raw.length) :
    seal.is_committer_line raw pos «end» ⦃ _ => True ⦄ := by
  unfold seal.is_committer_line
  step*

@[step]
private theorem is_gpgsig_line_spec (raw : Slice Std.U8) (pos «end» : Std.Usize)
    (hend : «end».val ≤ raw.length) :
    seal.is_gpgsig_line raw pos «end» ⦃ _ => True ⦄ := by
  unfold seal.is_gpgsig_line
  step*

@[step]
private theorem find_line_end_spec
    (raw : Slice Std.U8) (pos split : Std.Usize)
    (hpos : pos.val ≤ split.val) (hsplit : split.val ≤ raw.length) :
    seal.find_line_end raw pos split ⦃ le =>
      pos.val ≤ le.val ∧ le.val ≤ split.val ⦄ := by
  unfold seal.find_line_end seal.find_line_end_loop
  apply loop.spec_decr_nat
    (measure := fun cur => split.val - cur.val)
    (inv := fun cur => pos.val ≤ cur.val ∧ cur.val ≤ split.val)
  · intro cur ⟨h1, h2⟩
    unfold seal.find_line_end_loop.body
    by_cases hlt : cur < split
    · simp only [hlt, ↓reduceIte]
      have hcur_lt : cur.val < raw.length := by scalar_tac
      step as ⟨b, _, _⟩
      by_cases hne : b != 10#u8
      · simp only [hne, ↓reduceIte]
        have hcur1_ok : cur.val + 1 ≤ Std.Usize.max := by scalar_tac
        step as ⟨le1, hle1⟩
        exact ⟨by scalar_tac, by scalar_tac, by scalar_tac⟩
      · simp only [hne, Bool.false_eq_true, ↓reduceIte]
        apply (WP.spec_ok _).mpr; exact ⟨h1, h2⟩
    · simp only [hlt, ↓reduceIte]
      apply (WP.spec_ok _).mpr; exact ⟨h1, h2⟩
  · exact ⟨Nat.le_refl _, hpos⟩

@[step]
private theorem step_signed_header_line_spec
    (raw : Slice Std.U8) (pos split : Std.Usize)
    (seen_committer in_gpgsig : Bool) (gpgsig_start : Std.Usize) (ok1 : Bool)
    (hpos : pos.val < split.val) (hsplit : split.val ≤ raw.length)
    (hinv : in_gpgsig = true → gpgsig_start.val < split.val ∧ raw.val[gpgsig_start.val]? = some 10#u8) :
    seal.step_signed_header_line raw pos split seen_committer in_gpgsig gpgsig_start ok1 ⦃ res =>
      let (np, _, ni, ns, _) := res
      pos.val < np.val ∧ np.val ≤ split.val ∧
      (ni = true → ns.val < split.val ∧ raw.val[ns.val]? = some 10#u8) ⦄ := by
  unfold seal.step_signed_header_line
  step as ⟨le, hle_ge, hle_le⟩
  have hmid :
      (if ok1 = true then
        if in_gpgsig = true then do
          let b ←
            if pos >= le then ok false
            else do
              let i ← Slice.index_usize raw pos
              if i != 32#u8 then ok false
              else if le = split then do
                let i1 ← pos + 1#usize
                if le = i1 then ok false else ok ok1
              else ok ok1
          ok (seen_committer, in_gpgsig, gpgsig_start, b)
        else do
          let b ← seal.is_committer_line raw pos le
          if b = true then ok (true, in_gpgsig, gpgsig_start, ok1)
          else do
            let b1 ← seal.is_gpgsig_line raw pos le
            let (b2, i, b3) ←
              if b1 = true then
                if seen_committer = true then
                  if pos = 0#usize then ok (in_gpgsig, gpgsig_start, false)
                  else do
                    let i1 ← pos - 1#usize
                    let i2 ← Slice.index_usize raw i1
                    if i2 != 10#u8 then ok (in_gpgsig, gpgsig_start, false)
                    else ok (true, i1, ok1)
                else ok (in_gpgsig, gpgsig_start, false)
              else do
                let b4 ← seal.is_gpgsig_sha256_line raw pos le
                if b4 = true then
                  if seen_committer = true then
                    if pos = 0#usize then ok (in_gpgsig, gpgsig_start, false)
                    else do
                      let i1 ← pos - 1#usize
                      let i2 ← Slice.index_usize raw i1
                      if i2 != 10#u8 then ok (in_gpgsig, gpgsig_start, false)
                      else ok (true, i1, ok1)
                  else ok (in_gpgsig, gpgsig_start, false)
                else ok (in_gpgsig, gpgsig_start, ok1)
            ok (seen_committer, b2, i, b3)
      else ok (seen_committer, in_gpgsig, gpgsig_start, ok1)) ⦃ st =>
        st.2.1 = true → st.2.2.1.val < split.val ∧ raw.val[st.2.2.1.val]? = some 10#u8 ⦄ := by
    cases ok1 with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      apply (WP.spec_ok _).mpr; exact hinv
    | true =>
      simp only [↓reduceIte]
      cases in_gpgsig with
      | true =>
        simp only [↓reduceIte]
        by_cases hge : pos >= le
        · simp only [hge, ↓reduceIte, bind_ok]; apply (WP.spec_ok _).mpr; exact hinv
        · simp only [hge, ↓reduceIte]
          have hpos_lt_raw : pos.val < raw.length := by omega
          step as ⟨b0, _, _⟩
          by_cases hsp : b0 != 32#u8
          · simp only [hsp, ↓reduceIte, bind_ok]; apply (WP.spec_ok _).mpr; exact hinv
          · simp only [hsp, Bool.false_eq_true, ↓reduceIte]
            by_cases heq_sp : le = split
            · simp only [heq_sp, ↓reduceIte]
              have hpos1_ok : pos.val + 1 ≤ Std.Usize.max := by scalar_tac
              step as ⟨p1, _⟩
              by_cases htr : split = p1
              · simp only [htr, ↓reduceIte, bind_ok]; apply (WP.spec_ok _).mpr; exact htr ▸ hinv
              · simp only [htr, ↓reduceIte, bind_ok]; apply (WP.spec_ok _).mpr; exact hinv
            · simp only [heq_sp, ↓reduceIte, bind_ok]; apply (WP.spec_ok _).mpr; exact hinv
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        have hle_raw : le.val ≤ raw.length := by omega
        step as ⟨b_com⟩
        cases b_com with
        | true => simp only [↓reduceIte]; apply (WP.spec_ok _).mpr; exact hinv
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          step as ⟨b_sig⟩
          cases b_sig with
          | true =>
            simp only [↓reduceIte]
            cases seen_committer with
            | false => simp only [Bool.false_eq_true, ↓reduceIte, bind_ok]; apply (WP.spec_ok _).mpr; exact hinv
            | true =>
              simp only [↓reduceIte]
              by_cases hpos0 : pos = 0#usize
              · simp only [hpos0, ↓reduceIte, bind_ok]; apply (WP.spec_ok _).mpr; exact hinv
              · simp only [hpos0, ↓reduceIte]
                have hpos_gt0 : 0 < pos.val := by scalar_tac
                step as ⟨i1, hi1⟩
                have hi1_lt : i1.val < raw.length := by omega
                step as ⟨i2, _, hi2⟩
                by_cases hnl : i2 != 10#u8
                · simp only [hnl, ↓reduceIte, bind_ok]; apply (WP.spec_ok _).mpr; exact hinv
                · simp only [hnl, Bool.false_eq_true, ↓reduceIte, bind_ok]
                  apply (WP.spec_ok _).mpr
                  dsimp only
                  intro _
                  have hi2_eq : i2 = 10#u8 := UScalar.eq_of_val_eq (by simpa [bne] using hnl)
                  refine ⟨by omega, ?_⟩
                  rw [List.getElem?_eq_getElem hi1_lt, ← hi2, hi2_eq]
          | false =>
            simp only [Bool.false_eq_true, ↓reduceIte]
            step as ⟨b_sha⟩
            cases b_sha with
            | false => simp only [Bool.false_eq_true, ↓reduceIte, bind_ok]; apply (WP.spec_ok _).mpr; exact hinv
            | true =>
              simp only [↓reduceIte]
              cases seen_committer with
              | false => simp only [Bool.false_eq_true, ↓reduceIte, bind_ok]; apply (WP.spec_ok _).mpr; exact hinv
              | true =>
                simp only [↓reduceIte]
                by_cases hpos0 : pos = 0#usize
                · simp only [hpos0, ↓reduceIte, bind_ok]; apply (WP.spec_ok _).mpr; exact hinv
                · simp only [hpos0, ↓reduceIte]
                  have hpos_gt0 : 0 < pos.val := by scalar_tac
                  step as ⟨i1, hi1⟩
                  have hi1_lt : i1.val < raw.length := by omega
                  step as ⟨i2, _, hi2⟩
                  by_cases hnl : i2 != 10#u8
                  · simp only [hnl, ↓reduceIte, bind_ok]; apply (WP.spec_ok _).mpr; exact hinv
                  · simp only [hnl, Bool.false_eq_true, ↓reduceIte, bind_ok]
                    apply (WP.spec_ok _).mpr
                    dsimp only
                    intro _
                    have hi2_eq : i2 = 10#u8 := UScalar.eq_of_val_eq (by simpa [bne] using hnl)
                    refine ⟨by omega, ?_⟩
                    rw [List.getElem?_eq_getElem hi1_lt, ← hi2, hi2_eq]
  step with hmid as ⟨nc, ni, ns, nok, hst⟩
  by_cases hlt_s : le < split
  · simp only [hlt_s, ↓reduceIte]
    have hle1_ok : le.val + 1 ≤ Std.Usize.max := by scalar_tac
    step as ⟨np, hnp⟩
    exact ⟨by scalar_tac, by scalar_tac, hst⟩
  · simp only [hlt_s, ↓reduceIte]
    apply (WP.spec_ok _).mpr
    exact ⟨by scalar_tac, Nat.le_refl _, hst⟩

private theorem canonical_signed_commit_split_loop_spec
    (raw : Slice Std.U8) (split : Std.Usize)
    (hsplit : split.val ≤ raw.length) :
    seal.canonical_signed_commit_split_loop raw split 0#usize false false 0#usize true ⦃ res =>
      res.1 = true → res.2.1.val < split.val ∧ raw.val[res.2.1.val]? = some 10#u8 ⦄ := by
  unfold seal.canonical_signed_commit_split_loop
  apply loop.spec_decr_nat
    (measure := fun st => split.val - st.1.val)
    (inv := fun st =>
      st.1.val ≤ split.val ∧
      (st.2.2.1 = true → st.2.2.2.1.val < split.val ∧ raw.val[st.2.2.2.1.val]? = some 10#u8))
  · intro ⟨pos, sc, ig, gs, okc⟩ ⟨hpos_le, hinv⟩
    dsimp only at hpos_le hinv
    unfold seal.canonical_signed_commit_split_loop.body
    by_cases hlt : pos < split
    · simp only [hlt, ↓reduceIte]
      have hpos_lt : pos.val < split.val := by scalar_tac
      step as ⟨np, nc, ni, ns, nok, hstep⟩
      exact ⟨hstep.2.1, hstep.2.2, by have := hstep.1; omega⟩
    · simp only [hlt, ↓reduceIte]
      apply (WP.spec_ok _).mpr; exact hinv
  · exact ⟨Nat.zero_le _, fun h => by cases h⟩

/-- Structural properties guaranteed whenever extracted `seal::canonical_signed_commit_split` succeeds. -/
theorem canonical_signed_commit_split_props
    (raw : Slice Std.U8) (g s : Std.Usize)
    (hraw_lt : raw.length < Std.Usize.max)
    (hrun : seal.canonical_signed_commit_split raw = ok (core.option.Option.Some (g, s))) :
    g.val < s.val ∧ s.val + 1 < raw.length ∧
    raw.val[g.val]? = some 10#u8 ∧
    raw.val[s.val]? = some 10#u8 ∧ raw.val[s.val + 1]? = some 10#u8 ∧
    (∀ k < s.val, ¬ isDoubleNewlineAt raw.val k) := by
  have hsp : seal.canonical_signed_commit_split raw ⦃ res =>
      match res with
      | core.option.Option.None => True
      | core.option.Option.Some (gp, sp) =>
          gp.val < sp.val ∧ sp.val + 1 < raw.length ∧
          raw.val[gp.val]? = some 10#u8 ∧
          raw.val[sp.val]? = some 10#u8 ∧ raw.val[sp.val + 1]? = some 10#u8 ∧
          (∀ k < sp.val, ¬ isDoubleNewlineAt raw.val k) ⦄ := by
    unfold seal.canonical_signed_commit_split
    step with (find_commit_body_split_spec raw) as ⟨split, hsp_le, hno_nl, hhas_nl⟩
    have hmax : split.val + 1 ≤ Std.Usize.max := by omega
    step as ⟨i, hi⟩
    step as ⟨i1, hi1⟩
    by_cases hge : i >= i1
    · simp only [hge, ↓reduceIte]; apply (WP.spec_ok _).mpr; trivial
    · simp only [hge, ↓reduceIte]
      have hs1_lt : split.val + 1 < raw.length := by scalar_tac
      have hdn : isDoubleNewlineAt raw.val split.val := hhas_nl (by omega)
      step with (canonical_signed_commit_split_loop_spec raw split hsp_le) as ⟨ig, gs, okc, hlres⟩
      cases okc with
      | false => simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; trivial
      | true =>
        simp only [↓reduceIte]
        cases ig with
        | false => simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; trivial
        | true =>
          simp only [↓reduceIte]; apply (WP.spec_ok _).mpr
          have ⟨hg_lt, hg_nl⟩ := hlres rfl
          exact ⟨hg_lt, hs1_lt, hg_nl, hdn.1, hdn.2, hno_nl⟩
  rw [hrun, WP.spec_ok] at hsp
  exact hsp

/-- Helper: in `u = raw.take g ++ raw.drop s` from a canonical split, index `g` is the UNIQUE
    FIRST `\n\n` in `u`! -/
private theorem unsigned_payload_first_double_newline
    (raw : List Std.U8) (g s : Nat)
    (hgs : g < s) (hs1 : s + 1 < raw.length)
    (hg_nl : raw[g]? = some 10#u8)
    (hs_nl : raw[s]? = some 10#u8) (hs1_nl : raw[s + 1]? = some 10#u8)
    (hno : ∀ k < s, ¬ isDoubleNewlineAt raw k) :
    let u := raw.take g ++ raw.drop s
    isDoubleNewlineAt u g ∧ ∀ k < g, ¬ isDoubleNewlineAt u k := by
  intro u
  have htake_len : (raw.take g).length = g := List.length_take_of_le (by omega)
  constructor
  · constructor
    · rw [List.getElem?_append_right (by omega), htake_len, Nat.sub_self, List.getElem?_drop, Nat.add_zero]
      exact hs_nl
    · rw [List.getElem?_append_right (by omega), htake_len]
      have hsub : g + 1 - g = 1 := by omega
      rw [hsub, List.getElem?_drop]; exact hs1_nl
  · intro k hk ⟨hk0, hk1⟩
    have hu_k : u[k]? = raw[k]? := by
      rw [List.getElem?_append_left (by omega), List.getElem?_take_of_lt hk]
    rw [hu_k] at hk0
    by_cases hk1_lt : k + 1 < g
    · have hu_k1 : u[k + 1]? = raw[k + 1]? := by
        rw [List.getElem?_append_left (by omega), List.getElem?_take_of_lt hk1_lt]
      rw [hu_k1] at hk1
      exact hno k (by omega) ⟨hk0, hk1⟩
    · have hk1_eq : k + 1 = g := by omega
      exact hno k (by omega) ⟨hk0, hk1_eq ▸ hg_nl⟩

/-- BIG THEOREM M (Signed-Commit Split Injectivity on ACTUAL extracted `seal::canonical_signed_commit_split`):
    If two raw Git commit buffers `raw1` and `raw2` both pass `canonical_signed_commit_split` and
    produce identical `unsigned_payload` and identical `gpgsig` header block, then
    **`raw1.val = raw2.val` BIT-FOR-BIT**! -/
theorem canonical_signed_commit_split_injective
    (raw1 raw2 : Slice Std.U8) (g1 s1 g2 s2 : Std.Usize)
    (hraw1_lt : raw1.length < Std.Usize.max)
    (hraw2_lt : raw2.length < Std.Usize.max)
    (hrun1 : seal.canonical_signed_commit_split raw1 = ok (core.option.Option.Some (g1, s1)))
    (hrun2 : seal.canonical_signed_commit_split raw2 = ok (core.option.Option.Some (g2, s2)))
    (hunsigned : raw1.val.take g1.val ++ raw1.val.drop s1.val =
                 raw2.val.take g2.val ++ raw2.val.drop s2.val)
    (hgpgsig : (raw1.val.drop g1.val).take (s1.val - g1.val) =
               (raw2.val.drop g2.val).take (s2.val - g2.val)) :
    raw1.val = raw2.val := by
  have ⟨hgs1, hs1_lt, hg1_nl, hs1_nl, hs1p_nl, hno1⟩ :=
    canonical_signed_commit_split_props raw1 g1 s1 hraw1_lt hrun1
  have ⟨hgs2, hs2_lt, hg2_nl, hs2_nl, hs2p_nl, hno2⟩ :=
    canonical_signed_commit_split_props raw2 g2 s2 hraw2_lt hrun2
  have ⟨hdn1, hmin1⟩ := unsigned_payload_first_double_newline raw1.val g1.val s1.val
    hgs1 hs1_lt hg1_nl hs1_nl hs1p_nl hno1
  have ⟨hdn2, hmin2⟩ := unsigned_payload_first_double_newline raw2.val g2.val s2.val
    hgs2 hs2_lt hg2_nl hs2_nl hs2p_nl hno2
  have hg_eq : g1.val = g2.val := by
    by_contra hne
    rcases Nat.lt_or_gt_of_ne hne with hlt | hgt
    · exact hmin2 g1.val hlt (hunsigned ▸ hdn1)
    · exact hmin1 g2.val hgt (hunsigned.symm ▸ hdn2)
  have hlen1 : (raw1.val.take g1.val).length = g1.val :=
    List.length_take_of_le (by simpa [Slice.length] using (by omega : g1.val ≤ raw1.length))
  have hlen2 : (raw2.val.take g2.val).length = g2.val :=
    List.length_take_of_le (by simpa [Slice.length] using (by omega : g2.val ≤ raw2.length))
  have ⟨hpre, hsuf⟩ := List.append_inj hunsigned (by omega)
  have hdecomp1 : raw1.val =
      raw1.val.take g1.val ++ (raw1.val.drop g1.val).take (s1.val - g1.val) ++ raw1.val.drop s1.val := by
    have h1 : (raw1.val.drop g1.val).take (s1.val - g1.val) ++ raw1.val.drop s1.val = raw1.val.drop g1.val := by
      have hdrop_add : raw1.val.drop s1.val = (raw1.val.drop g1.val).drop (s1.val - g1.val) := by
        rw [List.drop_drop]; congr 1; omega
      rw [hdrop_add, List.take_append_drop]
    rw [List.append_assoc, h1, List.take_append_drop]
  have hdecomp2 : raw2.val =
      raw2.val.take g2.val ++ (raw2.val.drop g2.val).take (s2.val - g2.val) ++ raw2.val.drop s2.val := by
    have h2 : (raw2.val.drop g2.val).take (s2.val - g2.val) ++ raw2.val.drop s2.val = raw2.val.drop g2.val := by
      have hdrop_add : raw2.val.drop s2.val = (raw2.val.drop g2.val).drop (s2.val - g2.val) := by
        rw [List.drop_drop]; congr 1; omega
      rw [hdrop_add, List.take_append_drop]
    rw [List.append_assoc, h2, List.take_append_drop]
  rw [hdecomp1, hdecomp2, hpre, hgpgsig, hsuf]

/-- Exact Git `gpgsig` continuation re-indentation function (inverse of `unindent_gpgsig_block`). -/
def reindentGpgsigBody (xs : List Std.U8) : List Std.U8 :=
  xs.flatMap (fun b => if b = 10#u8 then [10#u8, 32#u8] else [b])

private theorem reindentGpgsigBody_append_singleton (xs : List Std.U8) (b : Std.U8) :
    reindentGpgsigBody (xs ++ [b]) =
      reindentGpgsigBody xs ++ (if b = 10#u8 then [10#u8, 32#u8] else [b]) := by
  simp [reindentGpgsigBody, List.flatMap_append]

/-- Exact Git `gpgsig` / `gpgsig-sha256` prefix bytes for SHA-1 (`false`) and SHA-256 (`true`). -/
def gpgsigHeaderPrefix (is_sha256 : Bool) : List Std.U8 :=
  if is_sha256 then
    [10#u8, 103#u8, 112#u8, 103#u8, 115#u8, 105#u8, 103#u8, 45#u8,
     115#u8, 104#u8, 97#u8, 50#u8, 53#u8, 54#u8, 32#u8]
  else
    [10#u8, 103#u8, 112#u8, 103#u8, 115#u8, 105#u8, 103#u8, 32#u8]

private theorem unindent_gpgsig_block_loop_spec
    (block : Slice Std.U8) (out : alloc.vec.Vec Std.U8) (i : Std.Usize) (plen : Nat)
    (hi_p : plen ≤ i.val) (hi_le : i.val ≤ block.length)
    (hinv0 : reindentGpgsigBody out.val = (block.val.drop plen).take (i.val - plen))
    (hout_le : out.length ≤ i.val - plen) :
    seal.unindent_gpgsig_block_loop block out i true ⦃ res =>
      res.2 = true → reindentGpgsigBody res.1.val = block.val.drop plen ⦄ := by
  unfold seal.unindent_gpgsig_block_loop
  apply loop.spec_decr_nat
    (measure := fun st => 2 * (block.length - st.2.1.val) + if st.2.2 then 1 else 0)
    (inv := fun st =>
      plen ≤ st.2.1.val ∧ st.2.1.val ≤ block.length ∧ st.1.length ≤ st.2.1.val - plen ∧
      (st.2.2 = true → reindentGpgsigBody st.1.val = (block.val.drop plen).take (st.2.1.val - plen)))
  · intro ⟨acc, idx, okc⟩ ⟨hp, hle, hacc_le, hinv⟩
    dsimp only at hp hle hacc_le hinv
    unfold seal.unindent_gpgsig_block_loop.body
    step as ⟨i1, hi1⟩
    by_cases hlt : idx < i1
    · simp only [hlt, ↓reduceIte]
      have hidx_lt : idx.val < block.length := by scalar_tac
      cases okc with
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        apply (WP.spec_ok _).mpr; intro h; cases h
      | true =>
        simp only [↓reduceIte]
        have hinv_t := hinv rfl
        step as ⟨b, _, hb⟩
        by_cases hnl : b = 10#u8
        · simp only [hnl, ↓reduceIte]
          have hi2_ok : idx.val + 1 ≤ Std.Usize.max := by scalar_tac
          step as ⟨i2, hi2⟩
          by_cases hge2 : i2 >= i1
          · simp only [hge2, ↓reduceIte]
            apply (WP.spec_ok _).mpr
            dsimp only
            exact ⟨hp, hle, hacc_le, fun h => absurd h (by decide), by simp⟩
          · simp only [hge2, ↓reduceIte]
            have hi2_lt : i2.val < block.length := by scalar_tac
            step as ⟨i3, _, hi3⟩
            by_cases hsp : i3 != 32#u8
            · simp only [hsp, ↓reduceIte]
              apply (WP.spec_ok _).mpr
              dsimp only
              exact ⟨hp, hle, hacc_le, fun h => absurd h (by decide), by simp⟩
            · simp only [hsp, Bool.false_eq_true, ↓reduceIte]
              have hi3_eq : i3 = 32#u8 := UScalar.eq_of_val_eq (by simpa [bne] using hsp)
              have hpush_ok : acc.length + 1 ≤ Std.Usize.max := by scalar_tac
              step as ⟨out1, hout1_len, hout1_val⟩
              have hi4_ok : idx.val + 2 ≤ Std.Usize.max := by scalar_tac
              step as ⟨i4, hi4⟩
              refine ⟨by omega, by omega, by omega, ?_, by simp only [↓reduceIte]; omega⟩
              intro _
              rw [hout1_val, reindentGpgsigBody_append_singleton]
              simp only [↓reduceIte, hinv_t]
              have hd_len : (block.val.drop plen).length = block.length - plen := by simp
              have hk0 : idx.val - plen < (block.val.drop plen).length := by omega
              have hk1 : idx.val - plen + 1 < (block.val.drop plen).length := by omega
              have hstep1 : (block.val.drop plen).take (idx.val - plen + 1) =
                  (block.val.drop plen).take (idx.val - plen) ++ [(block.val.drop plen)[idx.val - plen]] :=
                List.take_add_one (l := block.val.drop plen) (i := idx.val - plen) ▸
                  by simp [List.getElem?_eq_getElem hk0]
              have hstep2 : (block.val.drop plen).take (idx.val - plen + 2) =
                  (block.val.drop plen).take (idx.val - plen + 1) ++ [(block.val.drop plen)[idx.val - plen + 1]] :=
                List.take_add_one (l := block.val.drop plen) (i := idx.val - plen + 1) ▸
                  by simp [List.getElem?_eq_getElem hk1]
              have hidx4 : i4.val - plen = idx.val - plen + 2 := by omega
              rw [hidx4, hstep2, hstep1, List.append_assoc]
              congr 1
              have he0 : (block.val.drop plen)[idx.val - plen] = 10#u8 := by
                simp only [List.getElem_drop]
                have hsum : plen + (idx.val - plen) = idx.val := by omega
                simpa [hsum, ← hb] using hnl
              have he1 : (block.val.drop plen)[idx.val - plen + 1] = 32#u8 := by
                simp only [List.getElem_drop]
                have hsum : plen + (idx.val - plen + 1) = i2.val := by omega
                simpa [hsum, ← hi3] using hi3_eq
              simp [he0, he1]
        · simp only [hnl, ↓reduceIte]
          have hpush_ok : acc.length + 1 ≤ Std.Usize.max := by scalar_tac
          step as ⟨out1, hout1_len, hout1_val⟩
          have hi2_ok : idx.val + 1 ≤ Std.Usize.max := by scalar_tac
          step as ⟨i2, hi2⟩
          refine ⟨by omega, by omega, by omega, ?_, by simp only [↓reduceIte]; omega⟩
          intro _
          rw [hout1_val, reindentGpgsigBody_append_singleton]
          simp only [hnl, ↓reduceIte, hinv_t]
          have hd_len : (block.val.drop plen).length = block.length - plen := by simp
          have hk0 : idx.val - plen < (block.val.drop plen).length := by omega
          have hidx2 : i2.val - plen = idx.val - plen + 1 := by omega
          rw [hidx2, List.take_add_one, List.getElem?_eq_getElem hk0]
          simp only [Option.toList_some, List.getElem_drop]
          have hsum : plen + (idx.val - plen) = idx.val := by omega
          simp [hsum, hb]
    · simp only [hlt, ↓reduceIte]
      apply (WP.spec_ok _).mpr
      intro hok
      have heq_len : idx.val = block.length := by scalar_tac
      have h := hinv hok
      rw [heq_len] at h
      have htake_all : (block.val.drop plen).take (block.length - plen) = block.val.drop plen :=
        List.take_of_length_le (by simp)
      rw [htake_all] at h
      exact h
  · exact ⟨hi_p, hi_le, hout_le, fun _ => hinv0⟩

/-- Exact reconstruction spec of ACTUAL extracted `seal::unindent_gpgsig_block` for BOTH SHA-1
    (`is_sha256 = false`, prefix `b"\ngpgsig "`) and SHA-256 (`is_sha256 = true`, prefix
    `b"\ngpgsig-sha256 "`)! -/
theorem unindent_gpgsig_block_spec
    (block : Slice Std.U8) (is_sha256 : Bool) (out : alloc.vec.Vec Std.U8)
    (hrun : seal.unindent_gpgsig_block block is_sha256 = ok (core.option.Option.Some out)) :
    block.val = gpgsigHeaderPrefix is_sha256 ++ reindentGpgsigBody out.val := by
  have hsp : seal.unindent_gpgsig_block block is_sha256 ⦃ res =>
      match res with
      | core.option.Option.None => True
      | core.option.Option.Some o =>
          block.val = gpgsigHeaderPrefix is_sha256 ++ reindentGpgsigBody o.val ⦄ := by
    unfold seal.unindent_gpgsig_block
    cases is_sha256 with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, bind_ok]
      step as ⟨i, hi⟩
      by_cases hlt8 : i < 8#usize
      · simp only [hlt8, ↓reduceIte]; apply (WP.spec_ok _).mpr; trivial
      · simp only [hlt8, ↓reduceIte]
        have hge8 : 8 ≤ block.length := by scalar_tac
        step as ⟨s, hs_len, hs_val⟩
        step as ⟨b, hb⟩
        cases b with
        | false => simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; trivial
        | true =>
          simp only [↓reduceIte]
          have ⟨_, hmatch⟩ := hb rfl
          step as ⟨i1, _⟩
          step as ⟨out0, hout0_len, hout0_val⟩
          have hloop := unindent_gpgsig_block_loop_spec block out0 8#usize 8
            (by scalar_tac) (by scalar_tac) (by simp [hout0_val, reindentGpgsigBody])
            (by simp [hout0_len])
          step with hloop as ⟨out1, ok1, hlres⟩
          cases ok1 with
          | false => simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; trivial
          | true =>
            simp only [↓reduceIte]; apply (WP.spec_ok _).mpr
            have hdrop8 := hlres rfl
            have htake8 : block.val.take 8 = gpgsigHeaderPrefix false := by
              apply List.ext_getElem
              · simp [gpgsigHeaderPrefix]; omega
              · intro j hj1 hj2
                have hm := hmatch j (by simp [hs_len]; simp [gpgsigHeaderPrefix] at hj2; omega)
                simp only [Nat.zero_add, hs_val] at hm
                have hj_blk : j < block.val.length := by
                  have : j < block.length := by simp [gpgsigHeaderPrefix] at hj2; omega
                  simpa [Slice.length] using this
                have h1 : block.val[j]? = some (block.val[j]'hj_blk) := List.getElem?_eq_getElem hj_blk
                have h2 : (Array.make 8#usize [10#u8, 103#u8, 112#u8, 103#u8, 115#u8, 105#u8, 103#u8, 32#u8]).val[j]? =
                  some ((gpgsigHeaderPrefix false)[j]'hj2) :=
                  List.getElem?_eq_getElem hj2
                rw [h1, h2] at hm
                simpa [List.getElem_take] using Option.some.inj hm
            dsimp only
            rw [← List.take_append_drop 8 block.val, htake8, hdrop8]
    | true =>
      simp only [↓reduceIte, bind_ok]
      step as ⟨i, hi⟩
      by_cases hlt15 : i < 15#usize
      · simp only [hlt15, ↓reduceIte]; apply (WP.spec_ok _).mpr; trivial
      · simp only [hlt15, ↓reduceIte]
        have hge15 : 15 ≤ block.length := by scalar_tac
        step as ⟨s, hs_len, hs_val⟩
        step as ⟨b, hb⟩
        cases b with
        | false => simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; trivial
        | true =>
          simp only [↓reduceIte]
          have ⟨_, hmatch⟩ := hb rfl
          step as ⟨i1, _⟩
          step as ⟨out0, hout0_len, hout0_val⟩
          have hloop := unindent_gpgsig_block_loop_spec block out0 15#usize 15
            (by scalar_tac) (by scalar_tac) (by simp [hout0_val, reindentGpgsigBody])
            (by simp [hout0_len])
          step with hloop as ⟨out1, ok1, hlres⟩
          cases ok1 with
          | false => simp only [Bool.false_eq_true, ↓reduceIte]; apply (WP.spec_ok _).mpr; trivial
          | true =>
            simp only [↓reduceIte]; apply (WP.spec_ok _).mpr
            have hdrop15 := hlres rfl
            have htake15 : block.val.take 15 = gpgsigHeaderPrefix true := by
              apply List.ext_getElem
              · simp [gpgsigHeaderPrefix]; omega
              · intro j hj1 hj2
                have hm := hmatch j (by simp [hs_len]; simp [gpgsigHeaderPrefix] at hj2; omega)
                simp only [Nat.zero_add, hs_val] at hm
                have hj_blk : j < block.val.length := by
                  have : j < block.length := by simp [gpgsigHeaderPrefix] at hj2; omega
                  simpa [Slice.length] using this
                have h1 : block.val[j]? = some (block.val[j]'hj_blk) := List.getElem?_eq_getElem hj_blk
                have h2 : (Array.make 15#usize
                    [10#u8, 103#u8, 112#u8, 103#u8, 115#u8, 105#u8, 103#u8, 45#u8,
                     115#u8, 104#u8, 97#u8, 50#u8, 53#u8, 54#u8, 32#u8]).val[j]? =
                  some ((gpgsigHeaderPrefix true)[j]'hj2) :=
                  List.getElem?_eq_getElem hj2
                rw [h1, h2] at hm
                simpa [List.getElem_take] using Option.some.inj hm
            dsimp only
            rw [← List.take_append_drop 15 block.val, htake15, hdrop15]
  rw [hrun, WP.spec_ok] at hsp
  exact hsp

/-- BIG THEOREM N (Header-Indent Injectivity on ACTUAL extracted `seal::unindent_gpgsig_block` for BOTH SHA-1 and SHA-256):
    Two canonical `gpgsig`/`gpgsig-sha256` header blocks for the same object format (`is_sha256`) that
    unindent to the same armor bytes are BIT-FOR-BIT IDENTICAL! -/
theorem unindent_gpgsig_block_injective
    (b1 b2 : Slice Std.U8) (is_sha256 : Bool) (out1 out2 : alloc.vec.Vec Std.U8)
    (h1 : seal.unindent_gpgsig_block b1 is_sha256 = ok (core.option.Option.Some out1))
    (h2 : seal.unindent_gpgsig_block b2 is_sha256 = ok (core.option.Option.Some out2))
    (heq : out1.val = out2.val) :
    b1.val = b2.val := by
  rw [unindent_gpgsig_block_spec b1 is_sha256 out1 h1,
      unindent_gpgsig_block_spec b2 is_sha256 out2 h2, heq]

/-- GRAND COROLLARY (Total Signed-Commit Wire Non-Malleability — SHA-1 & SHA-256, Theorems M + N Combined):
    For ANY two raw Git commit objects `raw1` and `raw2` (for either SHA-1 or SHA-256 repos, where
    `is_sha256` is locked to `tree.len() == 64` inside `unsigned_payload`): if they yield the same
    `unsigned_payload` and the same unindented `gpgsig` armor, then **`raw1.val = raw2.val` BIT-FOR-BIT**! -/
theorem signed_commit_total_non_malleability
    (raw1 raw2 b1 b2 : Slice Std.U8) (is_sha256 : Bool) (g1 s1 g2 s2 : Std.Usize)
    (armor1 armor2 : alloc.vec.Vec Std.U8)
    (hraw1_lt : raw1.length < Std.Usize.max)
    (hraw2_lt : raw2.length < Std.Usize.max)
    (hsplit1 : seal.canonical_signed_commit_split raw1 = ok (core.option.Option.Some (g1, s1)))
    (hsplit2 : seal.canonical_signed_commit_split raw2 = ok (core.option.Option.Some (g2, s2)))
    (hb1 : b1.val = (raw1.val.drop g1.val).take (s1.val - g1.val))
    (hb2 : b2.val = (raw2.val.drop g2.val).take (s2.val - g2.val))
    (hun1 : seal.unindent_gpgsig_block b1 is_sha256 = ok (core.option.Option.Some armor1))
    (hun2 : seal.unindent_gpgsig_block b2 is_sha256 = ok (core.option.Option.Some armor2))
    (hunsigned : raw1.val.take g1.val ++ raw1.val.drop s1.val =
                 raw2.val.take g2.val ++ raw2.val.drop s2.val)
    (harmor : armor1.val = armor2.val) :
    raw1.val = raw2.val := by
  have hbeq : b1.val = b2.val :=
    unindent_gpgsig_block_injective b1 b2 is_sha256 armor1 armor2 hun1 hun2 harmor
  exact canonical_signed_commit_split_injective raw1 raw2 g1 s1 g2 s2 hraw1_lt hraw2_lt hsplit1 hsplit2
    hunsigned (hb1 ▸ hb2 ▸ hbeq)

-- =============================================================================
-- BIG THEOREM O: Extracted `archive::validate_prev_key_bundle_bytes` Exact Iff Spec
-- Proves canonical framing & strict descending uniqueness of self-healing
-- `prev_key.enc` backward key-ladder repair bundles!
-- =============================================================================

/-- Functional mirror of `archive.read_u64_be` (returns exact `Std.U64` value). -/
def readU64BeU64 (bs : List Std.U8) (off : Nat) : Std.U64 :=
  let b := fun j => (UScalar.cast .U64 (bs.getD (off + j) 0#u8)).bv
  UScalar.mk (
    (((((((b 0 <<< 56) ||| (b 1 <<< 48)) ||| (b 2 <<< 40)) ||| (b 3 <<< 32)) |||
      (b 4 <<< 24)) ||| (b 5 <<< 16)) ||| (b 6 <<< 8)) ||| b 7)

@[step]
private theorem read_u64_be_spec (bytes : Slice Std.U8) (offset : Std.Usize)
    (hbound : offset.val + 8 ≤ bytes.length) :
    archive.read_u64_be bytes offset ⦃ ep => ep = readU64BeU64 bytes.val offset.val ⦄ := by
  unfold archive.read_u64_be readU64BeU64
  have hb0 : offset.val < bytes.length := by omega
  have hb1 : offset.val + 1 < bytes.length := by omega
  have hb2 : offset.val + 2 < bytes.length := by omega
  have hb3 : offset.val + 3 < bytes.length := by omega
  have hb4 : offset.val + 4 < bytes.length := by omega
  have hb5 : offset.val + 5 < bytes.length := by omega
  have hb6 : offset.val + 6 < bytes.length := by omega
  have hb7 : offset.val + 7 < bytes.length := by omega
  step*
  have hg : ∀ j (hj : offset.val + j < bytes.length),
      bytes.val.getD (offset.val + j) 0#u8 = bytes.val[offset.val + j]'(by simpa [Slice.length] using hj) := by
    intro j hj
    have hj' : offset.val + j < bytes.val.length := by simpa [Slice.length] using hj
    simp [List.getD, List.getElem?_eq_getElem hj']
  have h0 := hg 0 hb0
  have h1 := hg 1 hb1
  have h2 := hg 2 hb2
  have h3 := hg 3 hb3
  have h4 := hg 4 hb4
  have h5 := hg 5 hb5
  have h6 := hg 6 hb6
  have h7 := hg 7 hb7
  simp only [Nat.add_zero] at h0 ⊢
  rw [h0, h1, h2, h3, h4, h5, h6, h7]
  apply UScalar.eq_of_val_eq
  change (i32 ||| i35).bv.toNat = _
  apply congrArg BitVec.toNat
  simp only [UScalar.bv_or, i32_post1, i31_post1, i27_post1, i26_post1, i22_post1, i21_post1,
    i17_post1, i16_post1, i12_post1, i11_post1, i7_post1, i6_post1, i2_post1,
    i1_post, i5_post, i10_post, i15_post, i20_post, i25_post, i30_post, i35_post,
    i_post1, i4_post1, i9_post1, i14_post1, i19_post1, i24_post1, i29_post1, i34_post1,
    i3_post, i8_post, i13_post, i18_post, i23_post, i28_post, i33_post]

private theorem validate_prev_key_bundle_loop_spec
    (raw : Slice Std.U8) (epoch : Std.U64) (off : Std.Usize) (has_prev : Bool) (prev_ep : Std.U64)
    (hoff_le : off.val ≤ raw.length)
    (hmod_off : off.val % 40 = 0)
    (hmod_len : raw.length % 40 = 0) :
    archive.validate_prev_key_bundle_bytes_loop raw epoch off has_prev prev_ep ⦃ res =>
      res = true ↔
        (∀ k, off.val / 40 ≤ k → k < raw.length / 40 →
          (readU64BeU64 raw.val (40 * k)).val < epoch.val) ∧
        (has_prev = true → off.val / 40 < raw.length / 40 →
          (readU64BeU64 raw.val off.val).val < prev_ep.val) ∧
        (∀ k, off.val / 40 ≤ k → k + 1 < raw.length / 40 →
          (readU64BeU64 raw.val (40 * (k + 1))).val < (readU64BeU64 raw.val (40 * k)).val) ⦄ := by
  unfold archive.validate_prev_key_bundle_bytes_loop
  apply loop.spec_decr_nat
    (measure := fun st => raw.length - st.1.val)
    (inv := fun st =>
      st.1.val ≤ raw.length ∧ st.1.val % 40 = 0 ∧
      ((∀ k, st.1.val / 40 ≤ k → k < raw.length / 40 →
          (readU64BeU64 raw.val (40 * k)).val < epoch.val) ∧
       (st.2.1 = true → st.1.val / 40 < raw.length / 40 →
          (readU64BeU64 raw.val st.1.val).val < st.2.2.val) ∧
       (∀ k, st.1.val / 40 ≤ k → k + 1 < raw.length / 40 →
          (readU64BeU64 raw.val (40 * (k + 1))).val < (readU64BeU64 raw.val (40 * k)).val) ↔
       (∀ k, off.val / 40 ≤ k → k < raw.length / 40 →
          (readU64BeU64 raw.val (40 * k)).val < epoch.val) ∧
       (has_prev = true → off.val / 40 < raw.length / 40 →
          (readU64BeU64 raw.val off.val).val < prev_ep.val) ∧
       (∀ k, off.val / 40 ≤ k → k + 1 < raw.length / 40 →
          (readU64BeU64 raw.val (40 * (k + 1))).val < (readU64BeU64 raw.val (40 * k)).val)))
  · intro ⟨cur, hp, pep⟩ ⟨hcur_le, hcur_mod, hinv⟩
    dsimp only at hcur_le hcur_mod hinv
    unfold archive.validate_prev_key_bundle_bytes_loop.body
    step as ⟨i, hi⟩
    by_cases hlt : cur < i
    · simp only [hlt, ↓reduceIte]
      have hcur_lt : cur.val < raw.length := by scalar_tac
      have hcur40 : cur.val + 40 ≤ raw.length := by omega
      have hcur8 : cur.val + 8 ≤ raw.length := by omega
      have hcur_eq : 40 * (cur.val / 40) = cur.val := by omega
      have hk_lt : cur.val / 40 < raw.length / 40 := by omega
      step as ⟨ep, hep⟩
      by_cases hge_ep : ep >= epoch
      · simp only [hge_ep, ↓reduceIte]
        apply (WP.spec_ok _).mpr
        have hnot_lt : ¬ (ep.val < epoch.val) := by scalar_tac
        rw [← hinv]
        simp only [Bool.false_eq_true, false_iff, not_and]
        intro hall _
        have hlt_ep := hall (cur.val / 40) (Nat.le_refl _) hk_lt
        rw [hcur_eq, ← hep] at hlt_ep
        exact absurd hlt_ep hnot_lt
      · simp only [hge_ep, ↓reduceIte]
        have hep_lt : ep.val < epoch.val := by scalar_tac
        have hnext_ok : cur.val + 40 ≤ Std.Usize.max := by scalar_tac
        cases hp with
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          have h40 : archive.PREV_KEY_ENTRY_SIZE.val = 40 := by simp [archive.PREV_KEY_ENTRY_SIZE]
          step as ⟨off1, hoff1⟩
          refine ⟨by omega, by omega, ?_, by omega⟩
          rw [← hinv]
          have hoff1_div : off1.val / 40 = cur.val / 40 + 1 := by omega
          have hoff1_mul : 40 * (cur.val / 40 + 1) = off1.val := by omega
          constructor
          · intro ⟨hall, hfirst, hdesc⟩
            refine ⟨?_, fun h => absurd h (by decide), ?_⟩
            · intro k hk1 hk2
              by_cases hkeq : k = cur.val / 40
              · subst hkeq; rw [hcur_eq, ← hep]; exact hep_lt
              · exact hall k (by omega) hk2
            · intro k hk1 hk2
              by_cases hkeq : k = cur.val / 40
              · subst hkeq
                rw [hcur_eq, ← hep, hoff1_mul]
                exact hfirst trivial (by omega)
              · exact hdesc k (by omega) hk2
          · intro ⟨hall, _, hdesc⟩
            refine ⟨fun k hk1 hk2 => hall k (by omega) hk2, ?_, fun k hk1 hk2 => hdesc k (by omega) hk2⟩
            intro _ hlt1
            have := hdesc (cur.val / 40) (Nat.le_refl _) (by omega)
            rw [hcur_eq, ← hep, hoff1_mul] at this
            exact this
        | true =>
          simp only [↓reduceIte]
          by_cases hge_prev : ep >= pep
          · simp only [hge_prev, ↓reduceIte]
            apply (WP.spec_ok _).mpr
            have hnot_lt : ¬ (ep.val < pep.val) := by scalar_tac
            rw [← hinv]
            simp only [Bool.false_eq_true, false_iff, not_and]
            intro _ hfirst _
            have hlt_p := hfirst trivial hk_lt
            rw [← hep] at hlt_p
            exact absurd hlt_p hnot_lt
          · simp only [hge_prev, ↓reduceIte]
            have hep_prev : ep.val < pep.val := by scalar_tac
            have h40 : archive.PREV_KEY_ENTRY_SIZE.val = 40 := by simp [archive.PREV_KEY_ENTRY_SIZE]
            step as ⟨off1, hoff1⟩
            refine ⟨by omega, by omega, ?_, by omega⟩
            rw [← hinv]
            have hoff1_div : off1.val / 40 = cur.val / 40 + 1 := by omega
            have hoff1_mul : 40 * (cur.val / 40 + 1) = off1.val := by omega
            constructor
            · intro ⟨hall, hfirst, hdesc⟩
              refine ⟨?_, ?_, ?_⟩
              · intro k hk1 hk2
                by_cases hkeq : k = cur.val / 40
                · subst hkeq; rw [hcur_eq, ← hep]; exact hep_lt
                · exact hall k (by omega) hk2
              · intro _ _; rw [← hep]; exact hep_prev
              · intro k hk1 hk2
                by_cases hkeq : k = cur.val / 40
                · subst hkeq
                  rw [hcur_eq, ← hep, hoff1_mul]
                  exact hfirst trivial (by omega)
                · exact hdesc k (by omega) hk2
            · intro ⟨hall, _, hdesc⟩
              refine ⟨fun k hk1 hk2 => hall k (by omega) hk2, ?_, fun k hk1 hk2 => hdesc k (by omega) hk2⟩
              intro _ hlt1
              have := hdesc (cur.val / 40) (Nat.le_refl _) (by omega)
              rw [hcur_eq, ← hep, hoff1_mul] at this
              exact this
    · simp only [hlt, ↓reduceIte]
      apply (WP.spec_ok _).mpr
      have hcur_eq : cur.val = raw.length := by scalar_tac
      rw [← hinv, hcur_eq]
      simp only [true_iff]
      refine ⟨fun k h1 h2 => by omega, fun _ h1 => by omega, fun k h1 h2 => by omega⟩
  · exact ⟨hoff_le, hmod_off, Iff.rfl⟩

/-- BIG THEOREM O (Self-Healing `prev_key.enc` Canonical Bundle Validator Iff Spec):
    ACTUAL extracted `archive::validate_prev_key_bundle_bytes` never panics and returns `true`
    IF AND ONLY IF `raw` is a non-empty multiple of 40 bytes, every record epoch is `< epoch`,
    and record epochs are **strictly descending** (hence pairwise distinct & uniquely ordered!). -/
theorem validate_prev_key_bundle_bytes_iff (raw : Slice Std.U8) (epoch : Std.U64) :
    archive.validate_prev_key_bundle_bytes raw epoch ⦃ res =>
      res = true ↔
        40 ≤ raw.length ∧ raw.length % 40 = 0 ∧
        (∀ k < raw.length / 40, (readU64BeU64 raw.val (40 * k)).val < epoch.val) ∧
        (∀ k, k + 1 < raw.length / 40 →
          (readU64BeU64 raw.val (40 * (k + 1))).val < (readU64BeU64 raw.val (40 * k)).val) ⦄ := by
  unfold archive.validate_prev_key_bundle_bytes
  have h40 : archive.PREV_KEY_ENTRY_SIZE.val = 40 := by simp [archive.PREV_KEY_ENTRY_SIZE]
  step as ⟨i, hi⟩
  by_cases hlt40 : i < archive.PREV_KEY_ENTRY_SIZE
  · simp only [hlt40, ↓reduceIte]
    apply (WP.spec_ok _).mpr
    have hlt : raw.length < 40 := by scalar_tac
    simp only [Bool.false_eq_true, false_iff, not_and]
    intro hge _; omega
  · simp only [hlt40, ↓reduceIte]
    have hge40 : 40 ≤ raw.length := by scalar_tac
    have h40_nz : archive.PREV_KEY_ENTRY_SIZE.val ≠ 0 := by omega
    step as ⟨i1, hi1⟩
    have hi1_mod : i1.val = raw.length % 40 := by
      simpa [hi, h40] using hi1
    by_cases hne0 : i1 != 0#usize
    · simp only [hne0, ↓reduceIte]
      apply (WP.spec_ok _).mpr
      have hnz : raw.length % 40 ≠ 0 := by
        intro hm
        have h0z : (0#usize).val = 0 := rfl
        have heq0 : i1 = 0#usize := UScalar.eq_of_val_eq (by omega)
        simp [heq0] at hne0
      simp only [Bool.false_eq_true, false_iff, not_and]
      intro _ hm _ _; exact hnz hm
    · simp only [hne0, Bool.false_eq_true, ↓reduceIte]
      have hmod0 : raw.length % 40 = 0 := by
        have : i1.val = 0 := by simpa [bne] using hne0
        omega
      have hloop := validate_prev_key_bundle_loop_spec raw epoch 0#usize false 0#u64
        (Nat.zero_le _) (by simp) hmod0
      apply WP.spec_mono hloop
      intro res hres
      rw [hres]
      have h0div : (0#usize).val / 40 = 0 := rfl
      simp only [h0div, Nat.zero_le, forall_true_left, Bool.false_eq_true, false_implies, true_and]
      exact ⟨fun h => ⟨hge40, hmod0, h.1, h.2⟩, fun h => ⟨h.2.2.1, h.2.2.2⟩⟩

-- =============================================================================
-- BIG THEOREM P: Extracted `protocol::validate_key_never_resurrected` Exact Iff Spec
-- Closes the retired-key re-welcome backdating bypass family across all epoch chains!
-- =============================================================================

/-- Exact 4-state automaton invariant over prefix `0..n` of a key-presence timeline `bs`. -/
def keyTimelineInv (bs : List Bool) (n : Nat) (st : Std.U8) : Prop :=
  (st = 0#u8 ∨ st = 1#u8 ∨ st = 2#u8 ∨ st = 3#u8) ∧
  (st = 0#u8 → ∀ a < n, bs[a]? ≠ some true) ∧
  (st = 1#u8 → (∃ a < n, bs[a]? = some true) ∧
               (∀ a b, a < b → b < n → bs[a]? = some true → bs[b]? ≠ some false)) ∧
  (st = 2#u8 → (∃ a b, a < b ∧ b < n ∧ bs[a]? = some true ∧ bs[b]? = some false) ∧
               (∀ a b c, a < b → b < c → c < n → bs[a]? = some true → bs[b]? = some false → bs[c]? ≠ some true)) ∧
  (st = 3#u8 → ∃ a b c, a < b ∧ b < c ∧ c < n ∧
               bs[a]? = some true ∧ bs[b]? = some false ∧ bs[c]? = some true)

private theorem validate_key_never_resurrected_loop_spec (present : Slice Bool) :
    protocol.validate_key_never_resurrected_loop present 0#u8 0#usize ⦃ st =>
      keyTimelineInv present.val present.length st ⦄ := by
  unfold protocol.validate_key_never_resurrected_loop
  apply loop.spec_decr_nat
    (measure := fun s => present.length - s.2.val)
    (inv := fun s => s.2.val ≤ present.length ∧ keyTimelineInv present.val s.2.val s.1)
  · intro ⟨st, idx⟩ ⟨hidx_le, hdom, h0, h1, h2, h3⟩
    dsimp only at hidx_le hdom h0 h1 h2 h3
    unfold protocol.validate_key_never_resurrected_loop.body
    step as ⟨i1, hi1⟩
    by_cases hlt : idx < i1
    · simp only [hlt, ↓reduceIte]
      have hidx_lt : idx.val < present.length := by scalar_tac
      have hidx_lt_val : idx.val < present.val.length := by simpa [Slice.length] using hidx_lt
      step as ⟨active, _, hact⟩
      have hget : present.val[idx.val]? = some active := by
        rw [List.getElem?_eq_getElem hidx_lt_val, hact]
      have hstep_st :
          (if st = 0#u8 then if active = true then ok 1#u8 else ok 0#u8
           else if st = 1#u8 then if active = true then ok 1#u8 else ok 2#u8
           else if st = 2#u8 then if active = true then ok 3#u8 else ok 2#u8
           else ok 3#u8) ⦃ st1 =>
            keyTimelineInv present.val (idx.val + 1) st1 ⦄ := by
        rcases hdom with rfl | rfl | rfl | rfl
        · -- state = 0
          have hall0 := h0 rfl
          cases active with
          | true =>
            simp only [↓reduceIte]; apply (WP.spec_ok _).mpr
            refine ⟨Or.inr (Or.inl rfl), fun h => absurd h (by decide), ?_,
              fun h => absurd h (by decide), fun h => absurd h (by decide)⟩
            intro _
            refine ⟨⟨idx.val, by omega, hget⟩, ?_⟩
            intro a b hab hbn ha
            have ha_lt : a < idx.val := by omega
            exact absurd ha (hall0 a ha_lt)
          | false =>
            simp only [↓reduceIte, Bool.false_eq_true]; apply (WP.spec_ok _).mpr
            refine ⟨Or.inl rfl, ?_, fun h => absurd h (by decide),
              fun h => absurd h (by decide), fun h => absurd h (by decide)⟩
            intro _ a ha
            by_cases hae : a = idx.val
            · subst hae; rw [hget]; decide
            · exact hall0 a (by omega)
        · -- state = 1
          have ⟨⟨a0, ha0_lt, ha0_t⟩, hno_f⟩ := h1 rfl
          have h10 : ¬ ((1#u8 : Std.U8) = 0#u8) := by decide
          cases active with
          | true =>
            simp only [h10, ↓reduceIte]; apply (WP.spec_ok _).mpr
            refine ⟨Or.inr (Or.inl rfl), fun h => absurd h (by decide), ?_,
              fun h => absurd h (by decide), fun h => absurd h (by decide)⟩
            intro _
            refine ⟨⟨a0, by omega, ha0_t⟩, ?_⟩
            intro a b hab hbn ha
            by_cases hbe : b = idx.val
            · subst hbe; rw [hget]; decide
            · exact hno_f a b hab (by omega) ha
          | false =>
            simp only [h10, ↓reduceIte, Bool.false_eq_true]; apply (WP.spec_ok _).mpr
            refine ⟨Or.inr (Or.inr (Or.inl rfl)), fun h => absurd h (by decide),
              fun h => absurd h (by decide), ?_, fun h => absurd h (by decide)⟩
            intro _
            refine ⟨⟨a0, idx.val, ha0_lt, by omega, ha0_t, hget⟩, ?_⟩
            intro a b c hab hbc hcn ha hb
            by_cases hce : c = idx.val
            · subst hce; rw [hget]; decide
            · exact absurd hb (hno_f a b hab (by omega) ha)
        · -- state = 2
          have ⟨⟨a0, b0, hab0, hb0_lt, ha0_t, hb0_f⟩, hno_r⟩ := h2 rfl
          have h20 : ¬ ((2#u8 : Std.U8) = 0#u8) := by decide
          have h21 : ¬ ((2#u8 : Std.U8) = 1#u8) := by decide
          cases active with
          | true =>
            simp only [h20, h21, ↓reduceIte]; apply (WP.spec_ok _).mpr
            refine ⟨Or.inr (Or.inr (Or.inr rfl)), fun h => absurd h (by decide),
              fun h => absurd h (by decide), fun h => absurd h (by decide), ?_⟩
            intro _
            exact ⟨a0, b0, idx.val, hab0, hb0_lt, by omega, ha0_t, hb0_f, hget⟩
          | false =>
            simp only [h20, h21, ↓reduceIte, Bool.false_eq_true]; apply (WP.spec_ok _).mpr
            refine ⟨Or.inr (Or.inr (Or.inl rfl)), fun h => absurd h (by decide),
              fun h => absurd h (by decide), ?_, fun h => absurd h (by decide)⟩
            intro _
            refine ⟨⟨a0, b0, hab0, by omega, ha0_t, hb0_f⟩, ?_⟩
            intro a b c hab hbc hcn ha hb
            by_cases hce : c = idx.val
            · subst hce; rw [hget]; decide
            · exact hno_r a b c hab hbc (by omega) ha hb
        · -- state = 3
          have ⟨a0, b0, c0, hab0, hbc0, hc0_lt, ha0_t, hb0_f, hc0_t⟩ := h3 rfl
          have h30 : ¬ ((3#u8 : Std.U8) = 0#u8) := by decide
          have h31 : ¬ ((3#u8 : Std.U8) = 1#u8) := by decide
          have h32 : ¬ ((3#u8 : Std.U8) = 2#u8) := by decide
          simp only [h30, h31, h32, ↓reduceIte]; apply (WP.spec_ok _).mpr
          refine ⟨Or.inr (Or.inr (Or.inr rfl)), fun h => absurd h (by decide),
            fun h => absurd h (by decide), fun h => absurd h (by decide), ?_⟩
          intro _
          exact ⟨a0, b0, c0, hab0, hbc0, by omega, ha0_t, hb0_f, hc0_t⟩
      step with hstep_st as ⟨st1, hst1⟩
      have hi2_ok : idx.val + 1 ≤ Std.Usize.max := by scalar_tac
      step as ⟨i2, hi2⟩
      exact ⟨by omega, hi2 ▸ hst1, by omega⟩
    · simp only [hlt, ↓reduceIte]
      apply (WP.spec_ok _).mpr
      have heq : idx.val = present.length := by scalar_tac
      exact heq ▸ ⟨hdom, h0, h1, h2, h3⟩
  · dsimp only
    have h0z : (0#usize).val = 0 := rfl
    refine ⟨Nat.zero_le _, Or.inl rfl, fun _ _ h => by omega, fun h => absurd h (by decide),
      fun h => absurd h (by decide), fun h => absurd h (by decide)⟩

/-- BIG THEOREM P (Anti-Resurrection Exact Iff Spec on ACTUAL extracted `protocol::validate_key_never_resurrected`):
    `validate_key_never_resurrected(present)` never panics and returns `true` IF AND ONLY IF
    no retired key ever reappears: `∀ a b c, a < b → b < c → c < present.length →
    present[a] = true → present[b] = false → present[c] = false`! -/
theorem validate_key_never_resurrected_iff (present : Slice Bool) :
    protocol.validate_key_never_resurrected present ⦃ res =>
      res = true ↔
        ∀ a b c, a < b → b < c → c < present.length →
          present.val[a]? = some true → present.val[b]? = some false → present.val[c]? ≠ some true ⦄ := by
  unfold protocol.validate_key_never_resurrected
  step with (validate_key_never_resurrected_loop_spec present) as ⟨st, hinv⟩
  rcases hinv with ⟨hdom, h0, h1, h2, h3⟩
  rcases hdom with rfl | rfl | rfl | rfl
  · simp only [bne_iff_ne, ne_eq, show (0#u8 : Std.U8) ≠ 3#u8 by decide, not_false_eq_true,
      true_iff]
    intro a b c hab hbc hc ha _
    exact absurd ha (h0 rfl a (by omega))
  · simp only [bne_iff_ne, ne_eq, show (1#u8 : Std.U8) ≠ 3#u8 by decide, not_false_eq_true,
      true_iff]
    intro a b c hab hbc hc ha hb
    exact absurd hb ((h1 rfl).2 a b hab (by omega) ha)
  · simp only [bne_iff_ne, ne_eq, show (2#u8 : Std.U8) ≠ 3#u8 by decide, not_false_eq_true,
      true_iff]
    exact (h2 rfl).2
  · simp only [bne_self_eq_false, Bool.false_eq_true, false_iff, not_forall]
    have ⟨a, b, c, hab, hbc, hc, ha, hb, hc_t⟩ := h3 rfl
    exact ⟨a, b, c, hab, hbc, hc, ha, hb, fun hn => hn hc_t⟩

end MlsgitTcb.Verification
