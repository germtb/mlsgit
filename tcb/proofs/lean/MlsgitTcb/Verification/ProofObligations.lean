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
    alloc.vec.Vec.with_capacity T cap ⦃ v => v.length = 0 ⦄ := by
  unfold alloc.vec.Vec.with_capacity alloc.vec.Vec.new rust_primitives.sequence.seq_empty
  apply WP.spec_bind (Pₘ := fun s => s.length = 0)
  · exact (WP.spec_ok (Slice.new T)).mpr (by simp)
  · intro s hs; exact (WP.spec_ok s).mpr hs

private theorem listN_toList_length {α : Type _} {n : Nat} :
    ∀ (l : Aeneas.Data.ListN.ListN α n), l.toList.length = n
  | .nil => rfl
  | .cons _ xs => by simp [Aeneas.Data.ListN.ListN.toList, listN_toList_length xs]

@[step]
theorem vec_push_spec {T : Type _} (v : alloc.vec.Vec T) (x : T)
    (h : v.length + 1 ≤ Std.Usize.max) :
    alloc.vec.Vec.push v x ⦃ v' => v'.length = v.length + 1 ⦄ := by
  unfold alloc.vec.Vec.push rust_primitives.sequence.seq_push
  have hlen : (v.val ++ [x]).length ≤ Std.Usize.max := by simpa using h
  simp only [hlen, ↓reduceDIte]
  apply WP.spec_bind (Pₘ := fun s => s.length = v.length + 1)
  · exact (WP.spec_ok (Slice.from (v.val ++ [x]) hlen)).mpr (by
      simp [Slice.from, Slice.val, listN_toList_length])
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
-- 3. `archive::EpochKeyArchive::header_epoch_checked`
-- =========================================================================

/-- Theorem 4 (extracted Rust `header_epoch_checked` short-buffer rejection):
    For ANY slice shorter than 20 bytes (`8 + NONCE_SIZE`), `header_epoch_checked` returns `Err`. -/
@[step]
theorem header_epoch_checked_rejects_short (data : Slice Std.U8) (hlen : data.length < 20) :
    archive.EpochKeyArchive.header_epoch_checked data ⦃ r =>
      r = core.result.Result.Err (toStr "epoch_keys.enc is too short") ⦄ := by
  unfold archive.EpochKeyArchive.header_epoch_checked archive.HEADER_SIZE aead.NONCE_SIZE
  step*

-- =========================================================================
-- 4. `delta::apply_ops_bytes` (Full Unbounded Loop Invariants + Zip-Bomb Bound)
-- =========================================================================

/-- Theorem 5 (`apply_one_op` Equal-copy loop invariant):
    Copies `old_bytes[k..end]` into `out` with zero panics and exact output length bound. -/
@[step]
theorem apply_one_op_loop0_spec
    (old_bytes : Slice Std.U8) (out : alloc.vec.Vec Std.U8) («end» k : Std.Usize)
    (hk : k.val ≤ «end».val)
    (hend : «end».val ≤ old_bytes.length)
    (hbound : out.length + («end».val - k.val) ≤ 64 * 1024 * 1024) :
    delta.apply_one_op_loop0 old_bytes out «end» k ⦃ out' =>
      out'.length = out.length + («end».val - k.val) ∧ out'.length ≤ 64 * 1024 * 1024 ⦄ := by
  have hmax := max_64m_lt_usize_max
  unfold delta.apply_one_op_loop0
  apply loop.spec_decr_nat
    (measure := fun (_, cur_k) => «end».val - cur_k.val)
    (inv := fun (cur_out, cur_k) =>
      cur_k.val ≤ «end».val ∧
      cur_out.length + («end».val - cur_k.val) = out.length + («end».val - k.val))
  · intro ⟨cur_out, cur_k⟩ ⟨hcur_k, hcur_len⟩
    unfold delta.apply_one_op_loop0.body
    by_cases hlt : cur_k < «end»
    · simp only [hlt, ↓reduceIte]
      step*
      scalar_tac
    · simp only [hlt, ↓reduceIte]
      step*
      scalar_tac
  · exact ⟨hk, rfl⟩

/-- Theorem 6 (`apply_one_op` Insert-copy loop invariant):
    Copies `bytes[k..]` into `out` with zero panics and exact output length bound. -/
@[step]
theorem apply_one_op_loop1_spec
    (out : alloc.vec.Vec Std.U8) (bytes : Slice Std.U8) (k : Std.Usize)
    (hk : k.val ≤ bytes.length)
    (hbound : out.length + (bytes.length - k.val) ≤ 64 * 1024 * 1024) :
    delta.apply_one_op_loop1 out bytes k ⦃ out' =>
      out'.length = out.length + (bytes.length - k.val) ∧ out'.length ≤ 64 * 1024 * 1024 ⦄ := by
  have hmax := max_64m_lt_usize_max
  unfold delta.apply_one_op_loop1
  apply loop.spec_decr_nat
    (measure := fun (_, cur_k) => bytes.length - cur_k.val)
    (inv := fun (cur_out, cur_k) =>
      cur_k.val ≤ bytes.length ∧
      cur_out.length + (bytes.length - cur_k.val) = out.length + (bytes.length - k.val))
  · intro ⟨cur_out, cur_k⟩ ⟨hcur_k, hcur_len⟩
    unfold delta.apply_one_op_loop1.body
    step*
    all_goals scalar_tac
  · exact ⟨hk, rfl⟩

/-- Theorem 7 (`delta::apply_one_op` safety + anti-zip-bomb invariant):
    Preserves `pos ≤ old_bytes.length` and `out.length ≤ 64 MiB` across all `EditOp` variants. -/
@[step]
theorem apply_one_op_spec
    (old_bytes : Slice Std.U8) (op : delta.EditOp) (out : alloc.vec.Vec Std.U8) (pos : Std.Usize)
    (hpos : pos.val ≤ old_bytes.length)
    (hout : out.length ≤ 64 * 1024 * 1024)
    (hstr : match op with
      | delta.EditOp.Insert s => (_root_.String.toUTF8 s).size ≤ Std.Usize.max
      | _ => True) :
    delta.apply_one_op old_bytes op out pos ⦃ r =>
      r.2.1.length ≤ 64 * 1024 * 1024 ∧ r.2.2.val ≤ old_bytes.length ⦄ := by
  unfold delta.apply_one_op
  cases op with
  | Equal n =>
    step*
    · rw [‹o1 = _›] at o1_post
      simp only at o_post o1_post
      scalar_tac
  | Delete n =>
    step*
  | Insert s =>
    simp at hstr
    step*

/-- Theorem 8 (`delta::apply_ops_bytes` outer loop invariant):
    For ANY arbitrary-length sequence of edit ops, `apply_ops_bytes_loop` terminates cleanly
    and maintains the 64 MiB output size cap and source position bounds. -/
@[step]
theorem apply_ops_bytes_loop_spec
    (old_bytes : Slice Std.U8) (ops : Slice delta.EditOp)
    (out : alloc.vec.Vec Std.U8) (pos : Std.Usize) (err_code : Std.U8) (idx : Std.Usize)
    (hidx : idx.val ≤ ops.length)
    (hpos : pos.val ≤ old_bytes.length)
    (hout : out.length ≤ 64 * 1024 * 1024)
    (hstrs : ∀ (j : Nat) (hj : j < ops.length),
      match ops.val[j]'(by simpa [Slice.length] using hj) with
      | delta.EditOp.Insert s => (_root_.String.toUTF8 s).size ≤ Std.Usize.max
      | _ => True) :
    delta.apply_ops_bytes_loop old_bytes ops out pos err_code idx ⦃ r =>
      r.1.length ≤ 64 * 1024 * 1024 ∧ r.2.1.val ≤ old_bytes.length ⦄ := by
  unfold delta.apply_ops_bytes_loop
  apply loop.spec_decr_nat
    (measure := fun (_, _, _, cur_idx) => ops.length - cur_idx.val)
    (inv := fun (cur_out, cur_pos, _, cur_idx) =>
      cur_idx.val ≤ ops.length ∧
      cur_pos.val ≤ old_bytes.length ∧
      cur_out.length ≤ 64 * 1024 * 1024)
  · intro ⟨cur_out, cur_pos, cur_err, cur_idx⟩ ⟨hcur_idx, hcur_pos, hcur_out⟩
    unfold delta.apply_ops_bytes_loop.body
    step*
  · exact ⟨hidx, hpos, hout⟩

/-- Theorem 9 (extracted Rust `delta::apply_ops_bytes` end-to-end safety + anti-zip-bomb):
    For ANY source bytes and ANY arbitrary-length `ops` slice (including adversarial `usize::MAX`
    offsets), `apply_ops_bytes` NEVER panics, NEVER overflows, NEVER slices out of bounds,
    and every `Ok out` satisfies `out.length ≤ 64 MiB`. -/
theorem apply_ops_bytes_never_panics_and_bounded
    (old_bytes : Slice Std.U8) (ops : Slice delta.EditOp)
    (hstrs : ∀ (j : Nat) (hj : j < ops.length),
      match ops.val[j]'(by simpa [Slice.length] using hj) with
      | delta.EditOp.Insert s => (_root_.String.toUTF8 s).size ≤ Std.Usize.max
      | _ => True) :
    delta.apply_ops_bytes old_bytes ops ⦃ r =>
      ∀ out, r = core.result.Result.Ok out → out.length ≤ 64 * 1024 * 1024 ⦄ := by
  unfold delta.apply_ops_bytes
  step*
  by_cases hcap : i < i1
  · simp only [hcap, ↓reduceIte]
    step*
  · simp only [hcap, ↓reduceIte]
    step*

-- =========================================================================
-- 5. Unbounded Canonical Length-Prefixed Framing Injectivity (< 2^32)
-- =========================================================================

def lpEncode (xs : List UInt8) : List UInt8 :=
  let n := xs.length
  [ UInt8.ofNat (n / 16777216 % 256)
  , UInt8.ofNat (n / 65536 % 256)
  , UInt8.ofNat (n / 256 % 256)
  , UInt8.ofNat (n % 256) ] ++ xs

private theorem u32_be_inj {m n : Nat} (hm : m < 2 ^ 32) (hn : n < 2 ^ 32)
    (h0 : UInt8.ofNat (m / 16777216 % 256) = UInt8.ofNat (n / 16777216 % 256))
    (h1 : UInt8.ofNat (m / 65536 % 256) = UInt8.ofNat (n / 65536 % 256))
    (h2 : UInt8.ofNat (m / 256 % 256) = UInt8.ofNat (n / 256 % 256))
    (h3 : UInt8.ofNat (m % 256) = UInt8.ofNat (n % 256)) : m = n := by
  have h0' := congrArg UInt8.toNat h0
  have h1' := congrArg UInt8.toNat h1
  have h2' := congrArg UInt8.toNat h2
  have h3' := congrArg UInt8.toNat h3
  simp at h0' h1' h2' h3'
  omega

/-- Theorem 10 (unbounded framing injectivity):
    `lp(a1) ++ lp(b1) = lp(a2) ++ lp(b2)` implies `a1 = a2 ∧ b1 = b2` for ALL byte lists < 2^32. -/
theorem lpEncode_pair_injective (a1 b1 a2 b2 : List UInt8)
    (ha1 : a1.length < 2 ^ 32) (ha2 : a2.length < 2 ^ 32)
    (heq : lpEncode a1 ++ lpEncode b1 = lpEncode a2 ++ lpEncode b2) :
    a1 = a2 ∧ b1 = b2 := by
  unfold lpEncode at heq
  simp only [List.cons_append, List.nil_append, List.cons.injEq] at heq
  rcases heq with ⟨h0, h1, h2, h3, hrest⟩
  have hlen : a1.length = a2.length := u32_be_inj ha1 ha2 h0 h1 h2 h3
  have hsplit := List.append_inj hrest hlen
  refine ⟨hsplit.1, ?_⟩
  have hb := hsplit.2
  simp only [List.cons.injEq] at hb
  exact hb.2.2.2.2

end MlsgitTcb.Verification
