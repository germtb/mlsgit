module
public import MlsgitTcb.Verification.Git
public import MlsgitTcb.Verification.Integrity
@[expose] public section

open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb Checkout
open Preservation (Bytes Buffer Payload Written read preservation)

namespace Fidelity

variable {W : Type}
  (pack : String → Std.U64 → Payload → W)
  (unpack : String → Bytes → Std.U64 → W → Option Payload)
  (limit : Nat) (secret : Std.U64 → Bytes) (lookup : Std.U64 → RustM (Option Bytes))
  (both : Bytes → Bytes → Bytes → Bytes)
  (encodeWire : String → Chain W → Bytes)
  (decodeWire : Bytes → Option (String × Chain W))

-- Matches `filter.rs::fresh`: authenticates as ciphertext for this group at ANY path.
def GroupCiphertext (raw : Bytes) : Prop :=
  ∃ p c out, decodeWire raw = some (p, c) ∧ read (unpack p) lookup c = ok (some out)

def smudge (p : String) (c : Chain W) : RustM (Option Buffer) := read (unpack p) lookup c

-- Faithful `textconv`: identity on Git's smudged input (see executable Git contract).
def review (p : String) (c : Chain W) : RustM (Option Buffer) := smudge unpack lookup p c

-- Pre-188bda9 buggy `textconv`: decodes a second time when smudged bytes parse as ciphertext.
def badReview (p : String) (c : Chain W) : RustM (Option Buffer) := do
  let first ← smudge unpack lookup p c
  match first with
  | none => ok none
  | some b =>
    match decodeWire b.val with
    | some (q, inner) =>
      let second ← read (unpack q) lookup inner
      match second with
      | some plain => ok (some plain)
      | none => ok (some b)
    | none => ok (some b)

-- Formal negative control reproducing the P0 bug: double-decrypting `textconv` displays
-- the inner plaintext while every peer's checkout writes raw ciphertext to disk.
theorem double_textconv_hides_nesting
    (codec : ∀ path e payload, unpack path (secret e) e (pack path e payload) = some payload)
    (wire : ∀ path c, c ≠ [] → decodeWire (encodeWire path c) = some (path, c))
    {p q : String} {oldChain : Chain W} {plain raw : Buffer} {e : Std.U64}
    (written : Written (pack q) limit oldChain plain)
    (oldCovered : ∀ i w, (i, w) ∈ oldChain → lookup i ⦃ k => k = some (secret i) ⦄)
    (serialized : raw.val = encodeWire q oldChain)
    (cap : raw.length ≤ 64 * 1024 * 1024)
    (keyE : lookup e ⦃ k => k = some (secret e) ⦄) :
    let nested : Chain W := [(e, pack p e (.base raw))]
    (smudge unpack lookup p nested ⦃ r => ∃ out, r = some out ∧ out.val = raw.val ⦄) ∧
    (review unpack lookup p nested ⦃ r => ∃ out, r = some out ∧ out.val = raw.val ⦄) ∧
    (badReview unpack lookup decodeWire p nested ⦃ r => ∃ out, r = some out ∧ out.val = plain.val ⦄) := by
  intro nested
  have nonempty : oldChain ≠ [] := by cases written <;> simp
  have innerSpec := (preservation (pack q) (unpack q) secret (codec q) lookup oldCovered written).2.2
  obtain ⟨innerRes, hInner, innerOut, hInnerEq, hInnerVal⟩ := WP.spec_imp_exists innerSpec
  subst hInnerEq
  have outerWritten : Written (pack p) limit nested raw := .full e raw cap
  have outerCovered : ∀ i w, (i, w) ∈ nested → lookup i ⦃ k => k = some (secret i) ⦄ := by
    intro i w mem
    obtain ⟨rfl, rfl⟩ := (by simpa [nested] using mem : i = e ∧ w = pack p e (.base raw))
    exact keyE
  have outerSpec := (preservation (pack p) (unpack p) secret (codec p) lookup outerCovered outerWritten).2.2
  refine ⟨outerSpec, outerSpec, ?_⟩
  unfold badReview
  apply WP.spec_bind outerSpec
  rintro _ ⟨out, rfl, hVal⟩
  have hdec : decodeWire out.val = some (q, oldChain) := by
    rw [hVal, serialized]; exact wire q oldChain nonempty
  simp only [hdec, hInner, bind_ok, WP.spec_ok]
  exact ⟨innerOut, rfl, hInnerVal⟩

-- Same-lookup agreement for any chain whose epochs agree between two readers.
private theorem read_agree {l1 l2 : Std.U64 → RustM (Option Bytes)} {p : String} {c : Chain W}
    (agree : ∀ e w, (e, w) ∈ c → l1 e = l2 e) :
    read (unpack p) l1 c = read (unpack p) l2 c := by
  induction c with
  | nil => rfl
  | cons head tail ih =>
    obtain ⟨e, w⟩ := head
    simp only [Preservation.read]
    rw [agree e w (by simp)]
    congr 1; funext k
    cases k.bind (fun key => unpack p key e w) with
    | none => rfl
    | some payload =>
      cases payload with
      | base b => rfl
      | edit ops =>
        rw [ih (fun i x mem => agree i x (List.mem_cons_of_mem _ mem))]

-- Universal Review = Checkout across Merkle-authenticated trees, EVEN if a legacy or
-- rogue commit bypassed `clean` and stored ciphertext-as-plaintext.
theorem review_equals_checkout
    (hash : Bytes → Preservation.Key)
    {reviewerTree peerTree : List Integrity.Leaf} {ins bs : List Bytes} {rootR rootP : Preservation.Key}
    (builtR : Integrity.Built hash reviewerTree ins rootR)
    (builtP : Integrity.Built hash peerTree bs rootP)
    (safe : Integrity.NoCollision hash ins bs) (sameRoot : rootR.val = rootP.val)
    {lookupR lookupP : Std.U64 → RustM (Option Bytes)}
    {key blob : Bytes} {p : String} {c : Chain W}
    (mem : (.File, key, blob) ∈ peerTree)
    (parsed : decodeWire blob = some (p, c))
    (keysAgree : ∀ e w, (e, w) ∈ c → lookupR e = lookupP e) :
    (.File, key, blob) ∈ reviewerTree ∧
    (decodeWire blob).map (fun x => review unpack lookupR x.1 x.2) =
      (decodeWire blob).map (fun x => smudge unpack lookupP x.1 x.2) := by
  rw [Integrity.tree_binding hash builtR builtP safe sameRoot, parsed]
  exact ⟨mem, congrArg some (read_agree unpack keysAgree)⟩

-- Single-layer invariant: every stored slot decodes to non-ciphertext user content.
def SingleLayer (s : Git.Tree (Chain W)) : Prop :=
  ∀ k m c, s k = some (m, c) →
    read (unpack k.1) lookup c ⦃ r => ∃ b, r = some b ∧ ¬ GroupCiphertext unpack lookup decodeWire b.val ⦄

-- Anti-nesting clean filter: fresh writes and merges refuse authenticated group ciphertext;
-- exact reuse through extracted `protocol::worktree_action` needs no fresh encryption.
inductive GuardedPrepare (s : Git.Tree (Chain W)) (k : Git.Key) :
    Git.Action → Option (Nat × Chain W) → Prop where
  | write {m b c} :
      ¬ GroupCiphertext unpack lookup decodeWire b →
      Represents (pack k.1) limit secret lookup c b →
      GuardedPrepare s k (.write m b) (some (m, c))
  | reuse {m b c raw disk} :
      s k = some (m, c) →
      read (unpack k.1) lookup c = ok (some b) →
      protocol.worktree_action false disk raw b = ok .Reuse →
      GuardedPrepare s k (.write m disk.val) (some (m, c))
  | erase : GuardedPrepare s k .erase none
  | copy {i} : GuardedPrepare s k (.copy i) (s (k.1, i))
  | merge {m b o t present x y z choice c} :
      Git.Load unpack lookup s k.1 b x →
      Git.Load unpack lookup s k.1 o y →
      Git.Load unpack lookup s k.1 t z →
      protocol.merge_choice x present y z = ok choice →
      ¬ GroupCiphertext unpack lookup decodeWire (Git.select both x.val y.val z.val choice) →
      Represents (pack k.1) limit secret lookup c (Git.select both x.val y.val z.val choice) →
      GuardedPrepare s k (.merge m b o t present) (some (m, c))

inductive GuardedBatch : Git.Tree (Chain W) → List Git.Change → Git.Tree (Chain W) → Prop where
  | stop {s} : GuardedBatch s [] s
  | more {s k a out rest t} :
      GuardedPrepare pack unpack limit secret lookup both decodeWire s k a out →
      GuardedBatch (Function.update s k out) rest t →
      GuardedBatch s ((k, a) :: rest) t

-- Feeding ANY historical authenticated blob from ANY path (exact, or with trailing
-- newline, CRLF, BOM or appended lines — wherever `decodeWire` extracts its authentic
-- first block) is rejected as a fresh write; exact raw bytes classify as `.Hydrate`.
theorem nested_input_rejected
    (codec : ∀ path e payload, unpack path (secret e) e (pack path e payload) = some payload)
    (wire : ∀ path c, c ≠ [] → decodeWire (encodeWire path c) = some (path, c))
    {q : String} {oldChain : Chain W} {plain : Buffer}
    (written : Written (pack q) limit oldChain plain)
    (covered : ∀ i w, (i, w) ∈ oldChain → lookup i ⦃ k => k = some (secret i) ⦄) :
    (∀ candidate : Bytes,
      (candidate = encodeWire q oldChain ∨ decodeWire candidate = some (q, oldChain)) →
      GroupCiphertext unpack lookup decodeWire candidate) ∧
    ∀ (pending : Bool) (rawBuf : Buffer),
      rawBuf.val = encodeWire q oldChain → rawBuf.val ≠ plain.val →
      protocol.worktree_action pending rawBuf rawBuf plain ⦃ a => a = .Hydrate ⦄ := by
  have nonempty : oldChain ≠ [] := by cases written <;> simp
  have spec := (preservation (pack q) (unpack q) secret (codec q) lookup covered written).2.2
  obtain ⟨res, hrun, out, rfl, _⟩ := WP.spec_imp_exists spec
  refine ⟨fun candidate h => ?_, ?_⟩
  · rcases h with rfl | hdec
    · exact ⟨q, oldChain, out, wire q oldChain nonempty, hrun⟩
    · exact ⟨q, oldChain, out, hdec, hrun⟩
  · intro pending rawBuf _ hne
    apply WP.spec_mono (Preservation.checkout pending rawBuf rawBuf plain)
    intro a ha
    cases a <;> simp_all

private theorem guarded_to_plain {s k a out}
    (h : GuardedPrepare pack unpack limit secret lookup both decodeWire s k a out) :
    Git.Prepare pack unpack limit secret lookup both s k a out := by
  cases h with
  | write _ rep => exact .write rep
  | reuse h1 h2 h3 => exact .reuse h1 h2 h3
  | erase => exact .erase
  | copy => exact .copy
  | merge hb ho ht hc _ rep => exact .merge hb ho ht hc rep

private theorem guarded_step_single_layer
    (codec : ∀ path e payload, unpack path (secret e) e (pack path e payload) = some payload)
    {s k a out} (single : SingleLayer unpack lookup decodeWire s)
    (step : GuardedPrepare pack unpack limit secret lookup both decodeWire s k a out) :
    SingleLayer unpack lookup decodeWire (Function.update s k out) := by
  intro j m c hj
  by_cases eq : j = k
  · subst j
    simp only [Function.update_self] at hj
    cases step with
    | write hnot rep =>
      cases hj
      obtain ⟨cov, data, wr, heq⟩ := rep
      apply WP.spec_mono (preservation (pack k.1) (unpack k.1) secret (codec k.1) lookup cov wr).2.2
      rintro _ ⟨b, rfl, hval⟩
      exact ⟨b, rfl, by rw [hval, heq]; exact hnot⟩
    | reuse hs _ _ =>
      cases hj
      exact single k m c hs
    | erase => cases hj
    | @copy i => exact single (k.1, i) m c hj
    | merge _ _ _ _ hnot rep =>
      cases hj
      obtain ⟨cov, data, wr, heq⟩ := rep
      apply WP.spec_mono (preservation (pack k.1) (unpack k.1) secret (codec k.1) lookup cov wr).2.2
      rintro _ ⟨b, rfl, hval⟩
      exact ⟨b, rfl, by rw [hval, heq]; exact hnot⟩
  · simp only [Function.update_of_ne eq] at hj
    exact single j m c hj

-- Inductive preservation: any guarded Git transaction (committed or aborted) preserves
-- BOTH ordinary Git equivalence (`Git.Related`) AND single-layer non-nesting (`SingleLayer`).
theorem single_layer_preserved
    (codec : ∀ path e payload, unpack path (secret e) e (pack path e payload) = some payload)
    {s p t changes} (agree : Git.Related pack limit secret lookup s p)
    (single : SingleLayer unpack lookup decodeWire s)
    (steps : GuardedBatch pack unpack limit secret lookup both decodeWire s changes t)
    (published : Bool) :
    let res := if published then t else s
    Git.Related pack limit secret lookup res (if published then changes.foldl (Git.applyPlain both) p else p) ∧
    SingleLayer unpack lookup decodeWire res := by
  have plainBatch : Git.Batch pack unpack limit secret lookup both s changes t := by
    clear agree single
    induction steps with
    | stop => exact .stop
    | more st _ ih => exact .more (guarded_to_plain pack unpack limit secret lookup both decodeWire st) ih
  have rel := (Git.index_transaction codec agree plainBatch published).1
  refine ⟨rel, ?_⟩
  cases published with
  | false => exact single
  | true =>
    simp only [↓reduceIte]
    clear agree plainBatch rel
    induction steps with
    | stop => exact single
    | more st _ ih => exact ih (guarded_step_single_layer pack unpack limit secret lookup both decodeWire codec single st)


-- Extracted Rust `protocol::first_line_span`: exact bounds and perturbation invariance
-- over optional UTF-8 BOM, leading/trailing ASCII whitespace, trailing LF/CRLF, delta
-- chains and appended lines (the exact theorem that rejects whole-blob-only checks).
def IsWs (b : Std.U8) : Prop :=
  b.val = 32 ∨ b.val = 9 ∨ b.val = 10 ∨ b.val = 13 ∨ b.val = 12

def IsEol (b : Std.U8) : Prop := b.val = 10 ∨ b.val = 13

def IsBom (bs : Bytes) : Prop :=
  bs = [] ∨ bs = [239#u8, 187#u8, 191#u8]

def TrailingLines (suf : Bytes) : Prop :=
  (∀ b ∈ suf, IsWs b) ∨
  ∃ ws rest, suf = ws ++ rest ∧ (∀ b ∈ ws, IsWs b ∧ ¬IsEol b) ∧
    ∃ c tl, rest = c :: tl ∧ IsEol c

private theorem list_take_three {α : Type} (l : List α) (h : 3 ≤ l.length) :
    l.take 3 = [l[0]'(by omega), l[1]'(by omega), l[2]'(by omega)] := by
  cases l with
  | nil => simp at h
  | cons a l1 =>
    cases l1 with
    | nil => simp at h
    | cons b l2 =>
      cases l2 with
      | nil => simp at h
      | cons c l3 => rfl

private theorem is_ascii_ws_iff (b : Std.U8) :
    protocol.is_ascii_ws b ⦃ r => r = true ↔ IsWs b ⦄ := by
  unfold protocol.is_ascii_ws IsWs
  split_ifs <;> apply (WP.spec_ok _).mpr <;> constructor <;> intro h <;> scalar_tac

private theorem loop0_spec (raw : Slice Std.U8) (n start : Std.Usize)
    (hn : n.val = raw.length) (hs : start.val ≤ raw.length) :
    protocol.first_line_span_loop0 raw n start ⦃ s =>
      start.val ≤ s.val ∧ s.val ≤ raw.length ∧
      (∀ k, start.val ≤ k → k < s.val → ∀ b, raw.val[k]? = some b → IsWs b) ∧
      (∀ b, raw.val[s.val]? = some b → ¬IsWs b) ⦄ := by
  unfold protocol.first_line_span_loop0
  apply loop.spec_decr_nat
    (measure := fun cur => raw.length - cur.val)
    (inv := fun cur => start.val ≤ cur.val ∧ cur.val ≤ raw.length ∧
      ∀ k, start.val ≤ k → k < cur.val → ∀ b, raw.val[k]? = some b → IsWs b)
  · intro cur ⟨hlo, hhi, hall⟩
    unfold protocol.first_line_span_loop0.body
    by_cases hlt : cur < n
    · simp only [hlt, ↓reduceIte]
      have hcur : cur.val < raw.val.length := by simp [Slice.length] at *; scalar_tac
      step as ⟨b, _, hb⟩
      apply WP.spec_bind (is_ascii_ws_iff b)
      intro okb hokb
      cases okb with
      | true =>
        simp only [↓reduceIte]
        step as ⟨next, hnext⟩
        refine ⟨by scalar_tac, by scalar_tac, fun k hk1 hk2 x hx => ?_, by scalar_tac⟩
        by_cases eq : k = cur.val
        · subst k
          rw [List.getElem?_eq_getElem hcur, ← hb] at hx
          cases hx
          exact hokb.mp rfl
        · exact hall k hk1 (by scalar_tac) x hx
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
        refine ⟨hlo, hhi, hall, fun x hx => ?_⟩
        rw [List.getElem?_eq_getElem hcur, ← hb] at hx
        cases hx
        exact fun w => Bool.false_ne_true (hokb.mpr w)
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have hge : raw.val.length ≤ cur.val := by simp [Slice.length] at *; scalar_tac
      exact ⟨hlo, hhi, hall, fun x hx => by rw [List.getElem?_eq_none hge] at hx; cases hx⟩
  · exact ⟨le_rfl, hs, fun _ h1 h2 => by omega⟩

private theorem loop1_spec (raw : Slice Std.U8) (n start : Std.Usize)
    (hn : n.val = raw.length) (hs : start.val ≤ raw.length) :
    protocol.first_line_span_loop1 raw n start ⦃ e =>
      start.val ≤ e.val ∧ e.val ≤ raw.length ∧
      (∀ k, start.val ≤ k → k < e.val → ∀ b, raw.val[k]? = some b → ¬IsEol b) ∧
      (∀ b, raw.val[e.val]? = some b → IsEol b) ⦄ := by
  unfold protocol.first_line_span_loop1
  apply loop.spec_decr_nat
    (measure := fun cur => raw.length - cur.val)
    (inv := fun cur => start.val ≤ cur.val ∧ cur.val ≤ raw.length ∧
      ∀ k, start.val ≤ k → k < cur.val → ∀ b, raw.val[k]? = some b → ¬IsEol b)
  · intro cur ⟨hlo, hhi, hall⟩
    unfold protocol.first_line_span_loop1.body
    by_cases hlt : cur < n
    · simp only [hlt, ↓reduceIte]
      have hcur : cur.val < raw.val.length := by simp [Slice.length] at *; scalar_tac
      step as ⟨b, _, hb⟩
      by_cases h10 : (b != 10#u8) = true
      · simp only [h10, ↓reduceIte]
        by_cases h13 : (b != 13#u8) = true
        · simp only [h13, ↓reduceIte]
          step as ⟨next, hnext⟩
          refine ⟨by scalar_tac, by scalar_tac, fun k hk1 hk2 x hx => ?_, by scalar_tac⟩
          by_cases eq : k = cur.val
          · subst k
            rw [List.getElem?_eq_getElem hcur, ← hb] at hx
            cases hx
            rintro (e10 | e13)
            · simp only [bne_iff_ne] at h10; apply h10; exact UScalar.eq_of_val_eq e10
            · simp only [bne_iff_ne] at h13; apply h13; exact UScalar.eq_of_val_eq e13
          · exact hall k hk1 (by scalar_tac) x hx
        · simp only [h13, Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
          refine ⟨hlo, hhi, hall, fun x hx => ?_⟩
          rw [List.getElem?_eq_getElem hcur, ← hb] at hx
          cases hx
          right; simp only [bne_iff_ne] at h13; scalar_tac
      · simp only [h10, Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
        refine ⟨hlo, hhi, hall, fun x hx => ?_⟩
        rw [List.getElem?_eq_getElem hcur, ← hb] at hx
        cases hx
        left; simp only [bne_iff_ne] at h10; scalar_tac
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
      have hge : raw.val.length ≤ cur.val := by simp [Slice.length] at *; scalar_tac
      exact ⟨hlo, hhi, hall, fun x hx => by rw [List.getElem?_eq_none hge] at hx; cases hx⟩
  · exact ⟨le_rfl, hs, fun _ h1 h2 => by omega⟩

private theorem loop2_spec (raw : Slice Std.U8) (start init : Std.Usize)
    (hle : start.val ≤ init.val) (hi : init.val ≤ raw.length) :
    protocol.first_line_span_loop2 raw start init ⦃ e =>
      start.val ≤ e.val ∧ e.val ≤ init.val ∧
      (∀ k, e.val ≤ k → k < init.val → ∀ b, raw.val[k]? = some b → IsWs b) ∧
      (start.val < e.val → ∀ b, raw.val[e.val - 1]? = some b → ¬IsWs b) ⦄ := by
  unfold protocol.first_line_span_loop2
  apply loop.spec_decr_nat
    (measure := fun cur => cur.val)
    (inv := fun cur => start.val ≤ cur.val ∧ cur.val ≤ init.val ∧
      ∀ k, cur.val ≤ k → k < init.val → ∀ b, raw.val[k]? = some b → IsWs b)
  · intro cur ⟨hlo, hhi, hall⟩
    unfold protocol.first_line_span_loop2.body
    by_cases hgt : cur > start
    · simp only [hgt, ↓reduceIte]
      have hpos : 0 < cur.val := by scalar_tac
      step as ⟨prev, hprev⟩
      have hidx : prev.val < raw.val.length := by simp [Slice.length] at *; scalar_tac
      step as ⟨b, _, hb⟩
      apply WP.spec_bind (is_ascii_ws_iff b)
      intro okb hokb
      cases okb with
      | true =>
        simp only [↓reduceIte, WP.spec_ok]
        refine ⟨by scalar_tac, by scalar_tac, fun k hk1 hk2 x hx => ?_, by scalar_tac⟩
        by_cases eq : k = prev.val
        · subst k
          rw [List.getElem?_eq_getElem hidx, ← hb] at hx
          cases hx
          exact hokb.mp rfl
        · exact hall k (by scalar_tac) hk2 x hx
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
        refine ⟨hlo, hhi, hall, fun _ x hx => ?_⟩
        have heq : cur.val - 1 = prev.val := by scalar_tac
        rw [heq, List.getElem?_eq_getElem hidx, ← hb] at hx
        cases hx
        exact fun w => Bool.false_ne_true (hokb.mpr w)
    · simp only [hgt, ↓reduceIte, WP.spec_ok]
      exact ⟨hlo, hhi, hall, fun h => by exfalso; scalar_tac⟩
  · exact ⟨hle, le_rfl, fun _ h1 h2 => by omega⟩

-- Perturbation invariance on the ACTUAL extracted Rust `protocol::first_line_span`:
-- adding a UTF-8 BOM, leading whitespace/blank lines, trailing spaces, trailing LF/CRLF,
-- CRLF delta blocks or appended lines ALWAYS recovers the exact canonical first block.
theorem first_line_span_invariant (raw : Slice Std.U8) (bom ws block suf : Bytes)
    (shape : raw.val = bom ++ ws ++ block ++ suf)
    (hbom : IsBom bom) (hws : ∀ b ∈ ws, IsWs b)
    (hnonempty : block ≠ [])
    (hnoEol : ∀ b ∈ block, ¬IsEol b)
    (hfirst : ∀ b, block.head? = some b → ¬IsWs b)
    (hlast : ∀ b, block.getLast? = some b → ¬IsWs b)
    (hnoBomInBlock : bom = [] → raw.val.take 3 ≠ [239#u8, 187#u8, 191#u8])
    (hsuf : TrailingLines suf) :
    protocol.first_line_span raw ⦃ p =>
      p.1.val = bom.length + ws.length ∧
      p.2.val = bom.length + ws.length + block.length ∧
      (raw.val.drop p.1.val).take (p.2.val - p.1.val) = block ⦄ := by
  have hlen : raw.length = raw.val.length := rfl
  unfold protocol.first_line_span
  step as ⟨n, hn⟩
  -- Step 1: BOM skip reaches exact position `bom.length`
  have hbom_step : (if n >= 3#usize then do
      let i ← Slice.index_usize raw 0#usize
      if i = 239#u8 then do
        let i1 ← Slice.index_usize raw 1#usize
        if i1 = 187#u8 then do
          let i2 ← Slice.index_usize raw 2#usize
          if i2 = 191#u8 then ok 3#usize else ok 0#usize
        else ok 0#usize
      else ok 0#usize
    else ok 0#usize) ⦃ s0 => s0.val = bom.length ⦄ := by
    rcases hbom with rfl | rfl
    · by_cases h3 : n >= 3#usize
      · simp only [h3, ↓reduceIte]
        have hlt3 : 3 ≤ raw.val.length := by scalar_tac
        step as ⟨b0, _, hb0⟩
        by_cases e0 : b0 = 239#u8
        · simp only [e0, ↓reduceIte]
          step as ⟨b1, _, hb1⟩
          by_cases e1 : b1 = 187#u8
          · simp only [e1, ↓reduceIte]
            step as ⟨b2, _, hb2⟩
            by_cases e2 : b2 = 191#u8
            · exfalso
              apply hnoBomInBlock rfl
              have htake := list_take_three raw.val hlt3
              rw [htake, ← hb0, ← hb1, ← hb2, e0, e1, e2]
            · simp only [e2, ↓reduceIte, WP.spec_ok]; rfl
          · simp only [e1, ↓reduceIte, WP.spec_ok]; rfl
        · simp only [e0, ↓reduceIte, WP.spec_ok]; rfl
      · simp only [h3, ↓reduceIte, WP.spec_ok]; rfl
    · have hge3 : 3 ≤ raw.val.length := by rw [shape]; simp
      have h3 : n >= 3#usize := by scalar_tac
      simp only [h3, ↓reduceIte]
      step as ⟨b0, _, hb0⟩
      have e0 : b0 = 239#u8 := by rw [hb0]; simp [shape]
      simp only [e0, ↓reduceIte]
      step as ⟨b1, _, hb1⟩
      have e1 : b1 = 187#u8 := by rw [hb1]; simp [shape]
      simp only [e1, ↓reduceIte]
      step as ⟨b2, _, hb2⟩
      have e2 : b2 = 191#u8 := by rw [hb2]; simp [shape]
      simp only [e2, ↓reduceIte, WP.spec_ok]; rfl
  apply WP.spec_bind hbom_step
  intro s0 hs0
  have hs0le : s0.val ≤ raw.length := by rw [hs0, hlen, shape]; simp
  apply WP.spec_bind (loop0_spec raw n s0 hn hs0le)
  intro s1 ⟨h01, hs1le, hws01, hnotws1⟩
  have hblk_pos : 0 < block.length := List.length_pos_of_ne_nil hnonempty
  have hraw_eq : raw.val = (bom ++ ws) ++ (block ++ suf) := by simp [shape, List.append_assoc]
  have hfirst_at : raw.val[bom.length + ws.length]? = block.head? := by
    rw [hraw_eq, List.getElem?_append_right (by simp),
      show bom.length + ws.length - (bom ++ ws).length = 0 by simp,
      List.getElem?_append_left hblk_pos]
    cases block with
    | nil => contradiction
    | cons x xs => rfl
  have hs1eq : s1.val = bom.length + ws.length := by
    apply Nat.le_antisymm
    · by_contra hgt
      have hlt : bom.length + ws.length < s1.val := by omega
      cases hb : block.head? with
      | none => cases block <;> simp at hb hnonempty
      | some b =>
        rw [← hfirst_at] at hb
        exact hfirst b (by rwa [← hfirst_at]) (hws01 _ (by omega) hlt b hb)
    · by_contra hlt
      have hk : s1.val < bom.length + ws.length := by omega
      have hws_idx : s1.val - bom.length < ws.length := by omega
      have hget : raw.val[s1.val]? = some (ws[s1.val - bom.length]'hws_idx) := by
        rw [hraw_eq, List.getElem?_append_left (by simp; omega),
          List.getElem?_append_right (by omega), List.getElem?_eq_getElem hws_idx]
      exact hnotws1 _ hget (hws _ (List.getElem_mem hws_idx))
  apply WP.spec_bind (loop1_spec raw n s1 hn hs1le)
  intro e0 ⟨h1e0, he0le, hnoe0, heol0⟩
  have hblock_le_e0 : bom.length + ws.length + block.length ≤ e0.val := by
    by_contra hlt
    have hk : e0.val < bom.length + ws.length + block.length := by omega
    have hbi : e0.val - (bom.length + ws.length) < block.length := by omega
    have hget : raw.val[e0.val]? = some (block[e0.val - (bom.length + ws.length)]'hbi) := by
      rw [hraw_eq, List.getElem?_append_right (by simp; omega),
        show e0.val - (bom ++ ws).length = e0.val - (bom.length + ws.length) by simp,
        List.getElem?_append_left hbi, List.getElem?_eq_getElem hbi]
    exact hnoEol _ (List.getElem_mem hbi) (heol0 _ hget)
  apply WP.spec_bind (loop2_spec raw s1 e0 h1e0 he0le)
  intro e1 ⟨h1e1, he1e0, hws_tail, hnotws_last⟩
  have he1eq : e1.val = bom.length + ws.length + block.length := by
    apply Nat.le_antisymm
    · by_contra hgt
      have hlt : bom.length + ws.length + block.length < e1.val := by omega
      have hsi : e1.val - 1 - (bom.length + ws.length + block.length) < suf.length := by
        have : e1.val ≤ raw.val.length := he1e0.trans he0le
        rw [shape] at this; simp at this; omega
      have hget : raw.val[e1.val - 1]? =
          some (suf[e1.val - 1 - (bom.length + ws.length + block.length)]'hsi) := by
        rw [hraw_eq, List.getElem?_append_right (by simp; omega),
          show e1.val - 1 - (bom ++ ws).length = e1.val - 1 - (bom.length + ws.length) by simp,
          List.getElem?_append_right (by omega),
          show e1.val - 1 - (bom.length + ws.length) - block.length =
            e1.val - 1 - (bom.length + ws.length + block.length) by omega,
          List.getElem?_eq_getElem hsi]
      have hnotw := hnotws_last (by omega) _ hget
      rcases hsuf with hallws | ⟨tws, rest, rfl, htws, c, tl, rfl, hc⟩
      · exact hnotw (hallws _ (List.getElem_mem hsi))
      · have he0_bound : e0.val ≤ bom.length + ws.length + block.length + tws.length := by
          by_contra hbig
          have hpos_c : bom.length + ws.length + block.length + tws.length < e0.val := by omega
          have hgetc : raw.val[bom.length + ws.length + block.length + tws.length]? = some c := by
            rw [hraw_eq, List.getElem?_append_right (by simp; omega),
              show bom.length + ws.length + block.length + tws.length - (bom ++ ws).length =
                block.length + tws.length by simp; omega,
              List.getElem?_append_right (by omega),
              show block.length + tws.length - block.length = tws.length by omega,
              List.getElem?_append_right (le_rfl), Nat.sub_self]; rfl
          exact hnoe0 _ (by omega) hpos_c c hgetc hc
        have hlt_tws : e1.val - 1 - (bom.length + ws.length + block.length) < tws.length := by omega
        rw [List.getElem_append_left hlt_tws] at hnotw
        exact hnotw (htws _ (List.getElem_mem hlt_tws)).1
    · by_contra hlt
      have hk : e1.val ≤ bom.length + ws.length + block.length - 1 := by omega
      have hlast_idx : block.length - 1 < block.length := by omega
      have hget : raw.val[bom.length + ws.length + block.length - 1]? =
          some (block[block.length - 1]'hlast_idx) := by
        rw [hraw_eq, List.getElem?_append_right (by simp; omega),
          show bom.length + ws.length + block.length - 1 - (bom ++ ws).length = block.length - 1 by simp; omega,
          List.getElem?_append_left hlast_idx, List.getElem?_eq_getElem hlast_idx]
      have hlast_eq : block.getLast? = some (block[block.length - 1]'hlast_idx) := by
        rw [List.getLast?_eq_getElem?, List.getElem?_eq_getElem hlast_idx]
      exact hlast _ hlast_eq (hws_tail _ hk (by omega) _ hget)
  simp only [WP.spec_ok]
  refine ⟨hs1eq, he1eq, ?_⟩
  rw [hs1eq, he1eq, hraw_eq,
    show bom.length + ws.length = (bom ++ ws).length by simp,
    List.drop_left,
    show (bom ++ ws).length + block.length - (bom ++ ws).length = block.length by omega,
    List.take_left]

end Fidelity
