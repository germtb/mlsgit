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

end Fidelity
