module
public import MlsgitTcb.Verification.ProofObligations
@[expose] public section

open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow mlsgit_tcb
open MlsgitTcb.Verification

namespace Preservation
abbrev Bytes := List Std.U8
abbrev Buffer := Slice Std.U8
abbrev Script := Slice delta.EditOp

theorem same (a b : Buffer) :
    protocol.same_bytes a b ⦃ r => r = true ↔ a.val = b.val ⦄ := by
  unfold protocol.same_bytes
  step as ⟨n, hn⟩
  step as ⟨m, hm⟩
  by_cases ne : (n != m) = true
  · simp only [ne, ↓reduceIte, WP.spec_ok, Bool.false_eq_true, false_iff]
    intro eq
    have len := congrArg List.length eq
    simp only [bne_iff_ne] at ne
    scalar_tac
  simp only [ne, Bool.false_eq_true, ↓reduceIte]
  have eq : a.length = b.length := by simp only [bne_iff_ne] at ne; scalar_tac
  unfold protocol.same_bytes_loop
  apply loop.spec_decr_nat (measure := fun i => a.length - i.val)
    (inv := fun i => i.val ≤ a.length ∧ ∀ j < i.val, a.val[j]? = b.val[j]?)
  · intro i ⟨bound, prev⟩
    unfold protocol.same_bytes_loop.body
    step as ⟨l,hl⟩
    by_cases lt : i < l
    · simp only [lt, ↓reduceIte]
      step as ⟨x,_,hx⟩
      step as ⟨y,_,hy⟩
      by_cases diff : (x != y) = true
      · simp only [diff, ↓reduceIte, WP.spec_ok, Bool.false_eq_true, false_iff]
        intro he
        have xy : x = y := by rw [hx,hy]; simp [he]
        simp [xy] at diff
      · simp only [diff, Bool.false_eq_true, ↓reduceIte]
        step as ⟨k,hk⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        intro j hj
        by_cases ji : j = i.val
        · subst j
          have xy : x = y := by
            have v : x.val = y.val := by simpa using diff
            cases x; cases y; congr; apply BitVec.eq_of_toNat_eq; exact v
          rw [List.getElem?_eq_getElem (by scalar_tac), List.getElem?_eq_getElem (by scalar_tac), ← hx, ← hy, xy]
        · exact prev j (by omega)
    · simp only [lt, ↓reduceIte, WP.spec_ok, true_iff]
      apply List.ext_getElem
      · exact eq
      intro j ha hb
      simpa [ha,hb] using prev j (by scalar_tac)
  · simp

def Fits (ops : Script) := ∀ j (hj : j < ops.val.length), match ops.val[j]'hj with
  | .Insert s => (_root_.String.toUTF8 s).size ≤ Std.Usize.max
  | _ => True

-- The generator need not be trusted. Even a well-formed script for different bytes is rejected.
theorem translation (old intended : Buffer) (ops : Script) (fit : Fits ops) :
    protocol.valid_translation old ops intended ⦃ valid => valid = true ↔
      evalOps old.val ops.val [] 0 = some (intended.val, old.length) ⦄ := by
  unfold protocol.valid_translation
  apply WP.spec_bind (apply_ops_bytes_functional_correctness_and_bounded old ops fit)
  intro r spec
  cases r with
  | Err msg => exact (WP.spec_ok _).mpr (by simp [spec.2 msg rfl intended.val])
  | Ok out =>
    have eval := (spec.1 out rfl).2
    have deref : alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref out ⦃ s => s.val = out.val ⦄ := by
      unfold alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref alloc.vec.Vec.as_slice rust_primitives.sequence.seq_to_slice
      exact (WP.spec_ok _).mpr rfl
    apply WP.spec_bind deref
    intro s hs
    apply WP.spec_mono (same s intended)
    intro v hv; simpa [eval, hs] using hv

-- This is the same classifier used by checkout hydration and the Git clean filter.
theorem checkout (pending : Bool) (disk raw plain : Buffer) :
    protocol.worktree_action pending disk raw plain ⦃ result => match result with
    | .Reuse => disk.val = plain.val
    | .Hydrate => disk.val = raw.val ∧ disk.val ≠ plain.val
    | .Encrypt => pending = false ∧ disk.val ≠ plain.val ∧ disk.val ≠ raw.val
    | .Conflict => pending = true ∧ disk.val ≠ plain.val ∧ disk.val ≠ raw.val ⦄ := by
  unfold protocol.worktree_action
  apply WP.spec_bind (same disk plain)
  intro p hp
  apply WP.spec_bind (same disk raw)
  intro c hc
  cases p <;> cases c <;> cases pending <;> simp_all

-- Exact, architecture-safe indexing. Malformed/truncated bodies cannot yield a slot.
theorem offset (len : Std.Usize) (epoch : Std.U64) :
    protocol.archive_offset len epoch ⦃ r => match r with
      | .None => len.val % 32 ≠ 0 ∨ len.val ≤ epoch.val * 32
      | .Some i => len.val % 32 = 0 ∧ i.val = epoch.val * 32 ∧ i.val + 32 ≤ len.val ⦄ := by
  unfold protocol.archive_offset
  step as ⟨rem,hr⟩
  by_cases bad : (rem != 0#usize) = true
  · simp only [bad, ↓reduceIte, WP.spec_ok]; left; scalar_tac
  simp only [bad, Bool.false_eq_true, ↓reduceIte]
  step as ⟨n, hn⟩
  step as ⟨m, hm⟩
  have mval : m.val = n.val := by
    rw [hm, UScalar.cast_val_eq, Nat.mod_eq_of_lt]
    have bits : UScalarTy.Usize.numBits ≤ 64 := by
      cases System.Platform.numBits_eq <;> simp [UScalarTy.numBits, *]
    exact Nat.lt_of_lt_of_le n.hBounds (Nat.pow_le_pow_right (by omega) bits)
  have aligned : len.val % 32 = 0 := by scalar_tac
  by_cases outside : epoch >= m
  · simp only [outside, ↓reduceIte, WP.spec_ok]; right; scalar_tac
  simp only [outside, ↓reduceIte]
  step as ⟨i, hi⟩
  have iv : i.val = epoch.val := by
    rw [hi, UScalar.cast_val_eq, Nat.mod_eq_of_lt]
    exact Nat.lt_trans (show epoch.val < n.val by scalar_tac) n.hBounds
  step as ⟨pos,hp⟩
  · scalar_tac

-- The wire codec includes path/group/sequence binding, padding, AEAD and JSON. No MLS state.
inductive Payload where
  | base (raw : Buffer)
  | edit (ops : Script)

variable {Wire : Type} (pack : Std.U64 → Payload → Wire)
  (unpack : Bytes → Std.U64 → Wire → Option Payload)
  (secret : Std.U64 → Bytes)

-- Newest block first. Full rewrites (including binary and compactions) start a new chain.
inductive Written (limit : Nat) : List (Std.U64 × Wire) → Buffer → Prop where
  | full (e : Std.U64) (data : Buffer) (cap : data.length ≤ 64 * 1024 * 1024) :
      Written limit [(e, pack e (.base data))] data
  | delta {tail old} (e : Std.U64) (ops : Script) (data : Buffer)
      (prior : Written limit tail old) (room : tail.length ≤ limit) (fits : Fits ops)
      (validated : protocol.valid_translation old ops data = ok true) :
      Written limit ((e, pack e (.edit ops)) :: tail) data

def read (lookup : Std.U64 → RustM (Option Bytes)) : List (Std.U64 × Wire) → RustM (Option Buffer)
  | [] => ok none
  | (epoch,wire) :: tail => do
    let k ← lookup epoch
    match k.bind (fun key => unpack key epoch wire) with
    | some (.base b) => if tail.isEmpty then ok (some b) else ok none
    | some (.edit ops) =>
      let prev ← read lookup tail
      match prev with
      | none => ok none
      | some old =>
        let r ← delta.apply_ops_bytes old ops
        match r with
        | .Ok data => ok (some data)
        | .Err _ => ok none
    | none => ok none

-- An arbitrary covered reader reconstructs exactly the intended bytes, not just valid UTF-8.
theorem preservation {chain : List (Std.U64 × Wire)} {limit : Nat} {data : Buffer}
    (codec : ∀ e payload, unpack (secret e) e (pack e payload) = some payload)
    (lookup : Std.U64 → RustM (Option Bytes))
    (covered : ∀ e w, (e,w) ∈ chain → lookup e ⦃ k => k = some (secret e) ⦄)
    (written : Written pack limit chain data) :
    chain.length ≤ limit + 1 ∧ data.length ≤ 64 * 1024 * 1024 ∧
    read unpack lookup chain ⦃ r => ∃ out, r = some out ∧ out.val = data.val ⦄ := by
  induction written with
  | full e data cap =>
    refine ⟨by simp, cap, ?_⟩
    rw [read]
    apply WP.spec_bind (covered e (pack e (.base data)) (by simp))
    rintro _ rfl
    simp [codec]
  | @delta tail old e ops data prior room fits checked ih =>
    have eval := translation old data ops fits
    rw [checked, WP.spec_ok] at eval
    have wanted := eval.mp rfl
    have correct (v : Buffer) (hv : v.val = old.val) :
        delta.apply_ops_bytes v ops ⦃ r => match r with
          | .Ok out => out.val = data.val ∧ data.length ≤ 64 * 1024 * 1024
          | .Err _ => False ⦄ := by
      have len : v.length = old.length := congrArg List.length hv
      apply WP.spec_mono (apply_ops_bytes_functional_correctness_and_bounded v ops fits)
      intro r spec
      rw [hv,len,wanted] at spec
      cases r with
      | Ok out =>
        obtain ⟨cap,h⟩ := spec.1 out rfl
        have eq := (Prod.mk.inj (Option.some.inj h)).1
        exact ⟨eq.symm, by simpa [Slice.length,eq] using cap⟩
      | Err msg => exact spec.2 msg rfl _ rfl
    have cap : data.length ≤ 64 * 1024 * 1024 := by
      obtain ⟨r,h⟩ := WP.spec_exists (correct old rfl)
      cases r <;> simp_all only
    refine ⟨by simpa using room, cap, ?_⟩
    rw [read]
    apply WP.spec_bind (covered e (pack e (.edit ops)) (by simp))
    rintro _ rfl
    simp only [Option.bind_some, codec]
    apply WP.spec_bind (ih (fun k w h => covered k w (List.mem_cons_of_mem _ h))).2.2
    rintro _ ⟨v,rfl,hv⟩
    apply WP.spec_bind (correct v hv)
    intro r hr
    cases r with
    | Err _ => exact False.elim hr
    | Ok out => exact (WP.spec_ok _).mpr ⟨out,rfl,hr.1⟩

abbrev Key := Array Std.U8 32#usize

def serialize (keys : List Key) : Bytes := keys.flatMap (fun k => k.val)

private theorem keySize (k : Key) : k.val.length = 32 := by
  have h := k.property
  have n : (32#usize : Std.Usize).val = 32 := rfl
  omega

theorem archiveSize (keys : List Key) : (serialize keys).length = keys.length * 32 := by
  induction keys with
  | nil => rfl
  | cons k rest ih =>
    change (k.val ++ serialize rest).length = _
    rw [List.length_append,keySize,ih,List.length_cons]; omega

def lookupSlot (body : Buffer) (e : Std.U64) : RustM (Option Bytes) := do
  let slot ← protocol.archive_offset (Slice.len body) e
  match slot with
  | none => ok none
  | some i => ok (some ((body.val.drop i.val).take 32))

theorem slot_roundtrip (keys : List Key) (body : Buffer) (payload : body.val = serialize keys)
    (e : Std.U64) (key : Key) (atEpoch : keys[e.val]? = some key) :
    lookupSlot body e ⦃ result => result = some key.val ⦄ := by
  have size : (Slice.len body).val = keys.length * 32 := by
    rw [Slice.len_val, Slice.length, payload, archiveSize]
  obtain ⟨lt,eq⟩ := List.getElem?_eq_some_iff.mp atEpoch
  unfold lookupSlot
  apply WP.spec_bind (offset _ _)
  intro slot hs
  cases slot with
  | none => simp only at hs; omega
  | some i =>
    obtain ⟨_,pos,_⟩ := hs
    apply (WP.spec_ok _).mpr
    have split := List.take_append_drop e.val keys
    rw [List.drop_eq_getElem_cons lt, eq] at split
    have pre : (serialize (keys.take e.val)).length = i.val := by
      rw [archiveSize,List.length_take,Nat.min_eq_left lt.le,pos]
    rw [payload, ← split]
    unfold serialize at *
    have take (rest : Bytes) : (key.val ++ rest).take 32 = key.val := by
      simpa only [keySize] using List.take_left (l₁ := key.val) (l₂ := rest)
    rw [List.flatMap_append, ← pre, List.drop_left, List.flatMap_cons, take]

-- No device or live roster occurs in the result. Coverage is required only for this file.
theorem offline_recovery {chain : List (Std.U64 × Wire)} {limit : Nat} {data body : Buffer}
    (keys : List Key) (payload : body.val = serialize keys)
    (codec : ∀ e payload, unpack (secret e) e (pack e payload) = some payload)
    (coverage : ∀ e w, (e,w) ∈ chain → ∃ k : Key, keys[e.val]? = some k ∧ k.val = secret e)
    (written : Written pack limit chain data) :
    read unpack (lookupSlot body) chain ⦃ r => ∃ out, r = some out ∧ out.val = data.val ⦄ := by
  refine (preservation pack unpack secret codec (lookupSlot body) ?_ written).2.2
  intro e w mem
  obtain ⟨k,idx,hk⟩ := coverage e w mem
  rw [← hk]; exact slot_roundtrip keys body payload e k idx

-- A read followed by a clean is a fixed point even during an interrupted attachment.
theorem read_clean {chain : List (Std.U64 × Wire)} {limit : Nat} {data : Buffer}
    (codec : ∀ e payload, unpack (secret e) e (pack e payload) = some payload)
    (lookup : Std.U64 → RustM (Option Bytes))
    (covered : ∀ e w, (e,w) ∈ chain → lookup e ⦃ k => k = some (secret e) ⦄)
    (written : Written pack limit chain data) (pending : Bool) (raw : Buffer) :
    read unpack lookup chain ⦃ r => ∃ out, r = some out ∧
      protocol.worktree_action pending data raw out ⦃ a => a = .Reuse ⦄ ⦄ := by
  apply WP.spec_mono (preservation pack unpack secret codec lookup covered written).2.2
  rintro _ ⟨out,rfl,eq⟩
  refine ⟨out,rfl,?_⟩
  apply WP.spec_mono (checkout pending data raw out)
  intro a ha
  cases a <;> simp_all

end Preservation
