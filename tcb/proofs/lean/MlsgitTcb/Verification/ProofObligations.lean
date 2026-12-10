/- Machine-checked Lean 4 proofs about hax-extracted Rust functions from `mlsgit-tcb`.

Run:
  cd tcb && cargo hax extract
  cd tcb/proofs/lean && lake build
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

/-- Theorem 2 (extracted Rust `aead::parse_hex_32`):
    For ANY byte slice of length ≠ 64, `parse_hex_32` never panics and always returns `Err`. -/
@[step]
theorem parse_hex_32_rejects_wrong_length (hex : Slice Std.U8) (hlen : hex.length ≠ 64) :
    aead.parse_hex_32 hex ⦃ r =>
      r = core.result.Result.Err (toStr "expected 64 hex chars for 32-byte key") ⦄ := by
  unfold aead.parse_hex_32 core.slice.Slice.len rust_primitives.slice.slice_length
  step*

/-- Theorem 3 (extracted Rust `archive::EpochKeyArchive::header_epoch_checked`):
    For ANY byte slice shorter than 20 bytes (`8 + NONCE_SIZE`), `header_epoch_checked`
    never panics and always returns `Err`. -/
@[step]
theorem header_epoch_checked_rejects_short (data : Slice Std.U8) (hlen : data.length < 20) :
    archive.EpochKeyArchive.header_epoch_checked data ⦃ r =>
      r = core.result.Result.Err (toStr "epoch_keys.enc is too short") ⦄ := by
  unfold archive.EpochKeyArchive.header_epoch_checked archive.HEADER_SIZE aead.NONCE_SIZE
    core.slice.Slice.len rust_primitives.slice.slice_length
  step*

/-- Theorem 4 (unbounded canonical framing injectivity — complements Kani's bounded check):
    Length-prefixed encoding `lp(a) ++ lp(b)` is injective over ALL arbitrary-length byte lists
    (including arbitrary NUL bytes and arbitrary lengths < 2^32). -/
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
