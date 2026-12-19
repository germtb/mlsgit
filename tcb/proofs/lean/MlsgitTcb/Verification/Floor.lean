module
public import MlsgitTcb.Verification.Wire
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb MlsgitTcb.Verification Wire

-- Freshness floor: pure additions preserve the prior floor; removals and rotations advance it.
namespace Floor

-- The signed kind of the transition into each epoch, public in `epoch_meta.json`.
-- Format 5 batches are homogeneous: a welcome only adds; removal and rotation exclude.
inductive Change where | add | remove | rotate

def excludes : Change → Bool
  | .add => false
  | _ => true

variable (kind : Nat → Change)

-- Last excluding transition at or before `E`; genesis counts as zero.
def floor : Nat → Nat
  | 0 => 0
  | n+1 => if excludes (kind (n+1)) then n+1 else floor n

private theorem bounded : ∀ E, floor kind E ≤ E
  | 0 => le_rfl
  | n+1 => by
    unfold floor
    split
    · exact le_rfl
    · exact (bounded n).trans (Nat.le_succ n)

private theorem real : ∀ E, 0 < floor kind E → excludes (kind (floor kind E)) = true
  | 0 => by simp [floor]
  | n+1 => by
    unfold floor
    split
    · intro _; assumption
    · exact real n

private theorem last : ∀ E c, 0 < c → c ≤ E → excludes (kind c) = true → c ≤ floor kind E
  | 0, c, pos, le, _ => by omega
  | n+1, c, pos, le, ex => by
    unfold floor
    split
    · exact le
    · next skip =>
      have : c ≠ n+1 := fun eq => skip (eq ▸ ex)
      exact last n c pos (by omega) ex

-- An excluded principal holds exactly the epoch keys below its cut (`Wire.knows_iff`).
-- Exact rule: content at epoch `e` evades every exclusion up to `E` iff `floor E ≤ e`.
theorem threshold_iff (E e : Nat) :
    (∀ c, 0 < c → c ≤ E → excludes (kind c) = true → ¬ Knows c e) ↔ floor kind E ≤ e := by
  constructor
  · intro safe
    by_contra low
    have pos : 0 < floor kind E := by omega
    exact safe _ pos (bounded kind E) (real kind E pos) (knows_iff.mpr (by omega))
  · intro above c pos le ex k
    have := last kind E c pos le ex
    have := knows_iff.mp k
    omega

-- Members, and later joiners through the backward ladder, hold every key up to `E`.
inductive Principal where
  | member
  | excluded (cut : Nat)

def Holds : Principal → Nat → Prop
  | .member, _ => True
  | .excluded c, e => Knows c e

-- An exclusion that already happened was a signed removal or rotation.
def Real (E : Nat) : Principal → Prop
  | .member => True
  | .excluded c => c ≤ E → 0 < c ∧ excludes (kind c) = true

-- Re-encrypting from an epoch between the floor and `E` changes nobody's access.
theorem addition_neutral (E e : Nat) (above : floor kind E ≤ e) (le : e ≤ E)
    (p : Principal) (real : Real kind E p) : Holds p e ↔ Holds p E := by
  cases p with
  | member => simp [Holds]
  | excluded c =>
    simp only [Holds, knows_iff]
    by_cases past : c ≤ E
    · obtain ⟨pos,ex⟩ := real past
      have := last kind E c pos past ex
      constructor <;> intro <;> omega
    · constructor <;> intro <;> omega

-- The extracted decisions already accept a floor as `required` with the live epoch as
-- `live`. Acceptance needs a member whose live key signed, so no rotation since sealing,
-- and bounds the seal, message and every newly introduced block by the floor.
theorem relaxed (lowest live sealed msg : Std.U64) (member liveSig histSig : Bool)
    (blocks : Slice Std.U64) (auth : protocol.CommitAuth)
    (signed : protocol.verify_commit_decision sealed live member liveSig histSig false = ok (.Ok auth))
    (fresh : protocol.verify_outgoing_epochs_decision lowest sealed true msg blocks = ok (.Ok ())) :
    lowest.val ≤ sealed.val ∧ sealed.val ≤ live.val ∧ member = true ∧ liveSig = true ∧
      lowest.val ≤ msg.val ∧ ∀ k (hk : k < blocks.length),
        lowest.val ≤ (blocks.val[k]'(by simpa [Slice.length] using hk)).val := by
  have sig := verify_commit_decision_post_removal_and_pcs_unforgeability sealed live member liveSig histSig false
  rw [signed, WP.spec_ok] at sig
  obtain ⟨le,mem,path⟩ := sig.1 auth rfl
  have out := verify_outgoing_epochs_decision_soundness lowest sealed true msg blocks
  rw [fresh, WP.spec_ok] at out
  obtain ⟨a,b,c⟩ := out.mp rfl
  refine ⟨a,le,mem,?_,b rfl,c⟩
  rcases path with ⟨_,live⟩ | ⟨_,_,_,never⟩
  · exact live
  · cases never

-- With `required` = floor, every epoch the publication introduces evades all removals and
-- rotations so far. Under the separate tree ceiling (`x ≤ live`), each such epoch is held by
-- exactly the principals who hold the live key: re-encryption after a welcome buys nothing.
theorem additions_need_no_reencryption (lowest live sealed msg : Std.U64)
    (member liveSig histSig : Bool) (blocks : Slice Std.U64) (auth : protocol.CommitAuth)
    (computed : lowest.val = floor kind live.val)
    (signed : protocol.verify_commit_decision sealed live member liveSig histSig false = ok (.Ok auth))
    (fresh : protocol.verify_outgoing_epochs_decision lowest sealed true msg blocks = ok (.Ok ()))
    (x : Nat) (introduced : x = sealed.val ∨ x = msg.val ∨ ∃ (k : Nat) (hk : k < blocks.length),
      x = (blocks.val[k]'(by simpa [Slice.length] using hk)).val) :
    (∀ c, 0 < c → c ≤ live.val → excludes (kind c) = true → ¬ Knows c x) ∧
      (x ≤ live.val → ∀ p, Real kind live.val p → (Holds p x ↔ Holds p live.val)) := by
  obtain ⟨s,_,_,_,m,b⟩ := relaxed lowest live sealed msg member liveSig histSig blocks auth signed fresh
  have above : floor kind live.val ≤ x := by
    rw [← computed]
    rcases introduced with rfl | rfl | ⟨k,hk,rfl⟩
    · exact s
    · exact m
    · exact b k hk
  exact ⟨(threshold_iff kind _ x).mpr above,
    fun ceiling p real => addition_neutral kind _ x above ceiling p real⟩


-- Pure additions never delete or rotate existing signing keys, so seals and messages
-- signed at or above the floor still validate under the author's live key at `E`.
theorem signer_persists (roster : Nat → Nat → Option Nat)
    (addOnly : ∀ n, kind (n+1) = .add → ∀ m k, roster n m = some k → roster (n+1) m = some k)
    (E e m k : Nat) (above : floor kind E ≤ e) (le : e ≤ E) (active : roster e m = some k) :
    roster E m = some k := by
  induction E with
  | zero =>
    have eq : e = 0 := by omega
    exact eq ▸ active
  | succ n ih =>
    by_cases top : e = n+1
    · exact top ▸ active
    have exFalse : excludes (kind (n+1)) = false := by
      cases h : excludes (kind (n+1)) with
      | false => rfl
      | true =>
        simp [floor, h] at above
        omega
    have isAdd : kind (n+1) = .add := by
      cases hk : kind (n+1) with
      | add => rfl
      | remove => simp [hk, excludes] at exFalse
      | rotate => simp [hk, excludes] at exFalse
    have below : floor kind n ≤ e := by
      simpa [floor, exFalse] using above
    exact addOnly n isAdd m k (ih below (by omega))


-- Exact optimality (negative control): if any exclusion happened at or before `E`,
-- relaxing even 1 epoch below `floor E` lets an excluded principal read that epoch.
theorem optimal (E t : Nat) (excluded : 0 < floor kind E) (below : t < floor kind E) :
    ∃ c, 0 < c ∧ c ≤ E ∧ excludes (kind c) = true ∧ Knows c t :=
  ⟨floor kind E, excluded, bounded kind E, real kind E excluded, knows_iff.mpr below⟩

open Publication Freshness
open Preservation (Bytes Buffer)

-- Floor-parameterized first-publication evidence: identical to `Publication.Evidence`
-- except `verify_outgoing_epochs_decision` takes `lowest` instead of `epoch`.
structure Evidence where
  otherChecks : Prop
  lowest : Std.U64
  epoch : Std.U64
  sealEpoch : Std.U64
  member : Bool
  liveSig : Bool
  historicalSig : Bool
  msgMember : Bool
  msgSig : Bool
  msg : Std.U64
  blocks : Slice Std.U64

def Evidence.guards (d : Evidence) : Prop :=
  d.otherChecks ∧ (d.msgMember = true ∧ d.msgSig = true ∧ d.msg.val ≤ d.sealEpoch.val) ∧
  (protocol.verify_commit_decision d.sealEpoch d.epoch d.member d.liveSig d.historicalSig false
    ⦃ r => ∃ a, r = core.result.Result.Ok a ⦄) ∧
  (protocol.verify_outgoing_epochs_decision d.lowest d.sealEpoch true d.msg d.blocks
    ⦃ r => r = core.result.Result.Ok () ⦄)

def Evidence.authorized (d : Evidence) : Prop :=
  d.otherChecks ∧ d.lowest.val ≤ d.sealEpoch.val ∧ d.sealEpoch.val ≤ d.epoch.val ∧
    d.member = true ∧ d.liveSig = true ∧
    (d.msgMember = true ∧ d.msgSig = true ∧ d.lowest.val ≤ d.msg.val ∧ d.msg.val ≤ d.sealEpoch.val) ∧
    ∀ k (hk : k < d.blocks.val.length), d.lowest.val ≤ (d.blocks.val[k]'hk).val

theorem guards_iff_authorized (d : Evidence) : d.guards ↔ d.authorized := by
  have sig := verify_commit_decision_post_removal_and_pcs_unforgeability
    d.sealEpoch d.epoch d.member d.liveSig d.historicalSig false
  have fresh := verify_outgoing_epochs_decision_soundness d.lowest d.sealEpoch true d.msg d.blocks
  constructor
  · rintro ⟨other, ⟨sender, verified, ceiling⟩, signed, epochs⟩
    obtain ⟨_, ⟨auth, _⟩, a, ha⟩ := WP.spec_exists (WP.spec_and sig signed)
    obtain ⟨le, mem, key⟩ := auth a ha
    obtain ⟨_, iff, eq⟩ := WP.spec_exists (WP.spec_and fresh epochs)
    obtain ⟨ge, msg, blocks⟩ := iff.mp eq
    exact ⟨other, ge, le, mem, by simp at key; tauto, ⟨sender, verified, msg rfl, ceiling⟩, blocks⟩
  · rintro ⟨other, ge, le, mem, live, ⟨sender, verified, mge, mle⟩, blocks⟩
    refine ⟨other, ⟨sender, verified, mle⟩, ?_,
      WP.spec_mono fresh (fun _ h => h.mpr ⟨ge, fun _ => mge, blocks⟩)⟩
    have h : ¬ d.sealEpoch > d.epoch := by scalar_tac
    simp [protocol.verify_commit_decision, h, mem, live]

def Evidence.toPub (d : Evidence) : Publication.Evidence :=
  ⟨d.otherChecks, d.epoch, d.sealEpoch, d.member, d.liveSig, d.historicalSig,
   d.msgMember, d.msgSig, d.msg, d.blocks⟩

-- Every block of every content leaf either meets `lowest` (newly introduced) or inherits
-- an exact contiguous prefix from ONE actual commit parent, with exact AAD framing.
def Bound (parents : Adapter.Parents) (source : Adapter.Sources) (x : Oid)
    (lowest ceiling : Nat) (f : Freshness.File) :=
  ∀ i b, f.current[i]? = some b →
    (f.decode b).path.val = f.path.val ∧ (f.decode b).seq.val = i ∧
    Adapter.Framed f i b ∧ (f.epoch b).val ≤ ceiling ∧
    (lowest ≤ (f.epoch b).val ∨ ∃ y ∈ parents x, ∃ blocks, source y f.path.val = some blocks ∧
      ∀ j ≤ i, ∃ a z, f.current[j]? = some a ∧ blocks[j]? = some z ∧ a.val = z.val)

theorem bind_row {sep : Bytes} {ps : Adapter.Parents} {source : Adapter.Sources} {x : Oid}
    {d : Evidence} {leaves : List Integrity.Leaf} {rows : List Adapter.Row}
    (trace : Adapter.Collected sep ps source x d.toPub leaves rows) (ok : d.authorized)
    (r : Adapter.Row) (mem : r ∈ rows) :
    Bound ps source x d.lowest.val d.epoch.val r.file := by
  intro i b atIndex
  obtain ⟨epochs, checked⟩ := read_spec r.file.read
  obtain ⟨path, seq, _⟩ := checked i b atIndex
  obtain ⟨top, maximum, cap⟩ := trace.ceiling r mem
  obtain ⟨_, _, sealLe, _, _, _, guard⟩ := ok
  have le : (r.file.epoch b).val ≤ d.epoch.val := by
    have member : (r.file.epoch b).val ∈ r.file.epochs.val.map (·.val) := by
      rw [epochs]
      exact List.mem_map.mpr ⟨_, List.mem_map.mpr ⟨b, List.mem_of_getElem? atIndex, rfl⟩, rfl⟩
    exact ((List.max?_eq_some_iff.mp maximum).2 _ member).trans (cap.trans sealLe)
  have hlink : (r.file.decode b).link.val =
      ((r.file.current.take i).foldl (fun _ x => r.file.digest x) r.file.empty).val := by
    have aux : ∀ {i0 prev floor bs es} (run : Read r.file.decode r.file.digest r.file.path i0 prev floor bs es)
        (j : Nat) (x : Buffer), bs[j]? = some x →
        (r.file.decode x).link.val = ((bs.take j).foldl (fun _ y => r.file.digest y) prev).val := by
      intro i0 prev floor bs es run
      induction run with
      | stop => intro _ _ h; simp at h
      | @visit n prev floor y ys e tail chk _ ih =>
        intro j x hx
        cases j with
        | zero =>
          simp at hx; subst x
          have sp := binding (r.file.decode y) r.file.path prev n floor ys.isEmpty
          rw [chk, WP.spec_ok] at sp
          exact ((sp e).mp rfl).2.1
        | succ j => simpa using ih j x (by simpa using hx)
    exact aux r.file.read i b atIndex
  refine ⟨path, by simpa using seq, ?_, le, ?_⟩
  · intro v knd group hk hg hp hl room
    let w := r.file.decode b
    apply WP.spec_mono (block_aad_bytes_spec v knd group w.path w.epoch w.seq _ w.link hk hg hp hl room)
    intro encoded frame
    have pos : w.seq.val = i := by simpa using seq
    dsimp only [w] at frame pos
    rw [frame, pos, path, hlink]
  by_cases inherited : Inherited r.file.current r.file.parents i
  · obtain ⟨c, member, matched⟩ := inherited
    obtain ⟨y, old, eq⟩ := trace.parentsBound r mem c member
    exact Or.inr ⟨y, old, c.parent, eq, matched⟩
  obtain ⟨out, acc, eq⟩ := trace.accumulated
  have cut := Nat.le_of_not_gt (mt (inherited_iff r.file.current r.file.parents i).mp inherited)
  have emitted : r.file.epoch b ∈ d.blocks.val := by
    change r.file.epoch b ∈ d.toPub.blocks.val
    rw [← eq, flattened acc]
    refine List.mem_flatMap.mpr ⟨r.file, List.mem_map.mpr ⟨r, mem, rfl⟩, List.mem_map.mpr ⟨b, ?_, rfl⟩⟩
    refine List.mem_iff_getElem?.mpr ⟨i - firstNew r.file.parents, ?_⟩
    rw [List.getElem?_drop, Nat.add_sub_of_le cut, atIndex]
  obtain ⟨k, hk, atK⟩ := List.mem_iff_getElem.mp emitted
  exact Or.inl (by rw [← atK]; exact guard k hk)

-- Outgoing attempt under the floor rule (accepted OR rejected by the host).
structure Attempt where
  parents : Adapter.Parents
  facts : List Entry → Entry → Oid → Evidence
  past : List Entry
  proposal : Entry
  checked : Imported parents (fun p e x => (facts p e x).guards) past proposal

abbrev Attempt.atCommit (a : Attempt) := a.facts a.past a.proposal

def New (a : Attempt) (x : Oid) :=
  Covered a.parents (a.past ++ [a.proposal]) x ∧ ¬ Covered a.parents a.past x

private theorem attempt_authorized {a : Attempt} {x} (fresh : New a x) : (a.atCommit x).authorized := by
  have full := imported_full _ _ a.checked
  exact (guards_iff_authorized _).mp (((full_cons _ _ _ _ []).mp full).1 x fresh.1 fresh.2)

inductive Sent (cut : Nat) : Wire.Item → Wire.Item → Prop where
  | fixed (v : Wire.Item) : Sent cut v v
  | message {a : Attempt} {x} {l r : Bytes} (fresh : New a x)
      (floorSet : (a.atCommit x).lowest.val = floor kind (a.atCommit x).epoch.val)
      (adopted : cut ≤ (a.atCommit x).epoch.val) (size : l.length = r.length) :
      Sent cut (.message, (a.atCommit x).msg.val, l) (.message, (a.atCommit x).msg.val, r)
  | block {a : Attempt} {x sep source leaves rows} {i : Nat} {b : Buffer} {l r : Bytes}
      (fresh : New a x)
      (floorSet : (a.atCommit x).lowest.val = floor kind (a.atCommit x).epoch.val)
      (adopted : cut ≤ (a.atCommit x).epoch.val)
      (trace : Adapter.Collected sep a.parents source x (a.atCommit x).toPub leaves rows)
      (row : Adapter.Row) (mem : row ∈ rows) (position : row.file.current[i]? = some b)
      (size : l.length = r.length)
      (same : ∀ y ∈ a.parents x, ∀ blocks, source y row.file.path.val = some blocks →
        (∀ j ≤ i, ∃ p q : Buffer, row.file.current[j]? = some p ∧ blocks[j]? = some q ∧ p.val = q.val) → l = r) :
      Sent cut (.block, (row.file.epoch b).val, l) (.block, (row.file.epoch b).val, r)

theorem protected_site {cut : Nat} (pos : 0 < cut) (ex : excludes (kind cut) = true)
    {l r : Wire.Item} (sent : Sent kind cut l r) :
    l = r ∨ (l.1 = r.1 ∧ l.2.1 = r.2.1 ∧ l.2.2.length = r.2.2.length ∧ ¬ Knows cut l.2.1) := by
  cases sent with
  | fixed => exact .inl rfl
  | message fresh floorSet adopted size =>
    have mge := (attempt_authorized fresh).2.2.2.2.2.1.2.2.1
    rw [floorSet] at mge
    exact .inr ⟨rfl, rfl, size, (threshold_iff kind _ _).mpr mge cut pos adopted ex⟩
  | block fresh floorSet adopted trace row mem position size same =>
    have bnd := bind_row trace (attempt_authorized fresh) row mem _ _ position
    rcases bnd.2.2.2.2 with ge | ⟨y, edge, blocks, src, matched⟩
    · rw [floorSet] at ge
      exact .inr ⟨rfl, rfl, size, (threshold_iff kind _ _).mpr ge cut pos adopted ex⟩
    · exact .inl (by rw [same y edge blocks src matched])

-- End-to-end wire confidentiality for addition-relaxed pushes (including rejected packs):
-- for EVERY real removal or rotation `cut`, the distinguishing bound is identical to `Wire.confidentiality`.
theorem wire_confidentiality {cut : Nat} (pos : 0 < cut) (ex : excludes (kind cut) = true)
    (real ideal : List Wire.Item → Nat) (keyCost siteCost : Nat)
    {left right : List Wire.Item} (sent : List.Forall₂ (Sent kind cut) left right)
    (keysL : Close (real left) (ideal left) keyCost)
    (keysR : Close (real right) (ideal right) keyCost)
    (single : ∀ before after (k : Wire.Kind) e (a b : Bytes), ¬ Knows cut e → a.length = b.length →
      Close (ideal (before ++ (k, e, a) :: after)) (ideal (before ++ (k, e, b) :: after)) siteCost) :
    Close (real left) (real right) (2 * keyCost + left.length * siteCost) := by
  have chain : ∀ xs ys, List.Forall₂ (Sent kind cut) xs ys → ∀ pre,
      Close (ideal (pre ++ xs)) (ideal (pre ++ ys)) (xs.length * siteCost) := by
    intro xs ys h
    induction h with
    | nil => simp [Close]
    | @cons x y xs ys first _ ih =>
      intro pre
      have one : Close (ideal (pre ++ x :: xs)) (ideal (pre ++ y :: xs)) siteCost := by
        rcases protected_site kind pos ex first with eq | ⟨knd, ep, size, unknown⟩
        · simp [eq, Close]
        obtain ⟨k, e, a⟩ := x
        obtain ⟨j, f, b⟩ := y
        simp only at knd ep
        subst j f
        exact single pre xs k e a b unknown size
      have rest := ih (pre ++ [y])
      simp only [Close, List.length_cons, Nat.succ_mul, List.append_assoc, List.singleton_append] at rest one ⊢
      omega
  have middle := chain left right sent []
  simp only [Close, List.nil_append] at middle keysL keysR ⊢
  omega


-- Exact equivalence between extracted Rust `protocol::next_freshness_floor` and `Floor.floor`.
theorem next_freshness_floor_spec (prev epoch : Std.U64) (additionOnly : Bool) :
    protocol.next_freshness_floor prev epoch additionOnly ⦃ r =>
      r.val = if epoch.val = 0 then 0 else if additionOnly then prev.val else epoch.val ⦄ := by
  unfold protocol.next_freshness_floor
  by_cases h0 : epoch = 0#u64
  · simp only [h0, ↓reduceIte, WP.spec_ok]; rfl
  · have hne : epoch.val ≠ 0 := by intro h; apply h0; exact UScalar.eq_of_val_eq h
    simp only [h0, hne, ↓reduceIte]
    cases additionOnly <;> simp [WP.spec_ok]

theorem extracted_floor_step (prev epoch : Std.U64) (k : Change) (n : Nat)
    (he : epoch.val = n + 1) (hp : prev.val = floor kind n) (hk : k = kind (n + 1)) :
    protocol.next_freshness_floor prev epoch (!excludes k) ⦃ r =>
      r.val = floor kind (n + 1) ⦄ := by
  apply WP.spec_mono (next_freshness_floor_spec prev epoch (!excludes k))
  intro r hr
  simp only [hr, show ¬(epoch.val = 0) by omega, ↓reduceIte, floor, ← hk]
  cases excludes k <;> simp [hp, he]

end Floor
