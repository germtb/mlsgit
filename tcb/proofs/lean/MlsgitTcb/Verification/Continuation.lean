module
public import MlsgitTcb.Verification.Successor
public import MlsgitTcb.Verification.Admission
public import MlsgitTcb.Verification.Isolation
@[expose] public section
open CoreModels Aeneas Aeneas.Std RustM Checkout
open Preservation (Bytes Buffer Payload Written read preservation)

namespace Publication.Continuity.Independent
open Successor

-- Neither a rotation nor a change of signing credential creates state from
-- nothing. This even allows an arbitrary predecessor key at every step.
theorem no_continuation {before after : World} {fs : List Frame}
    (lost : ∀ k, before k = false) (noJoin : ∀ f ∈ fs, ∀ k, f.source k ≠ .welcome)
    (run : Reach before fs after) : ∀ k, after k = false := by
  induction run with
  | start => exact lost
  | @step w f tail result actual _ _ ih =>
    apply ih
    · intro k
      cases h : f.source k with
      | welcome => exact False.elim (noJoin f (by simp) k h)
      | prior old => simp [advanceDevice,h,lost]
      | absent => simp [advanceDevice,h]
    · exact fun g mem => noJoin g (List.mem_cons_of_mem _ mem)

-- The actual extracted publication guard binds the group even if a key is
-- present in both rosters. A Git copy is not a new authorization domain.
theorem no_cross_group {s : State} {e : Entry} {membership : Bool}
    (v : SignerEvidence s e membership true) (different : v.group.val ≠ v.expected.val) : False :=
  different (evidence v).2.1

-- Old and new ciphertexts can have different wire types. The destination only
-- gets its fresh epoch-zero key, never the source lookup or a borrowed delta.
variable {A B : Type}
  {pack : String → Std.U64 → Payload → A}
  {unpack : String → Bytes → Std.U64 → A → Option Payload}
  {limit : Nat} {secret : Std.U64 → Bytes} {lookup : Std.U64 → RustM (Option Bytes)}
  {sealNew : String → Std.U64 → Payload → B}
  {openNew : String → Bytes → Std.U64 → B → Option Payload}

def genesisKey (key : Bytes) (e : Std.U64) : RustM (Option Bytes) :=
  ok (if e = 0#u64 then some key else none)

-- Exact shape, mode and path. A present but unreadable source is NOT absence.
def Transferred (decode : Bytes → Std.U64 → A → Option Payload)
    (keys : Std.U64 → RustM (Option Bytes)) (encode : Std.U64 → Payload → B) :
    Option (Nat × Chain A) → Option (Nat × Chain B) → Prop
  | none, none => True
  | some (m,c), some (n,d) => m = n ∧ ∃ b, read decode keys c = ok (some b) ∧
      d = [(0#u64,encode 0#u64 (.base b))]
  | _, _ => False

-- Construct the entire destination image of a selected readable snapshot.
-- No assumption about future epochs or the ability to sign in the old group.
theorem snapshot {src : Git.Tree (Chain A)} {plain : Git.Tree Bytes}
    (valid : Git.Related pack limit secret lookup src plain)
    (codec : ∀ path e payload, unpack path (secret e) e (pack path e payload) = some payload)
    (key : Bytes) (freshCodec : ∀ path b, openNew path key 0#u64 (sealNew path 0#u64 (.base b)) = some (.base b)) :
    ∃ dst : Git.Tree (Chain B),
      Git.Related sealNew 0 (fun _ => key) (genesisKey key) dst plain ∧
      ∀ k, Transferred (unpack k.1) lookup (sealNew k.1) (src k) (dst k) ∧
        ∀ m bytes, plain k = some (m,bytes) → ∃ c, dst k = some (m,c) ∧
          (read (openNew k.1) (genesisKey key) c ⦃ r => ∃ b, r = some b ∧ b.val = bytes ⦄) := by
  let image (k : Git.Key) (out : Option (Nat × Chain B)) : Prop :=
    Transferred (unpack k.1) lookup (sealNew k.1) (src k) out ∧
    match plain k, out with
    | none, none => True
    | some (m,bytes), some (n,c) => m = n ∧ Represents (sealNew k.1) 0 (fun _ => key) (genesisKey key) c bytes ∧
        (read (openNew k.1) (genesisKey key) c ⦃ r => ∃ b, r = some b ∧ b.val = bytes ⦄)
    | _, _ => False
  have each (k : Git.Key) : ∃ out, image k out := by
    have rel := valid k
    cases hs : src k with
    | none =>
      cases hp : plain k with
      | none => exact ⟨none, by simp [image,hs,hp,Transferred]⟩
      | some _ => simp [hs,hp] at rel
    | some v =>
      obtain ⟨m,c⟩ := v
      cases hp : plain k with
      | none => simp [hs,hp] at rel
      | some v =>
        obtain ⟨n,bytes⟩ := v
        rw [hs,hp] at rel
        obtain ⟨rfl,cover,b,written,rfl⟩ := rel
        obtain ⟨_,cap,readable⟩ := preservation _ _ _ (codec k.1) lookup cover written
        obtain ⟨_,opened,data,rfl,hb⟩ := WP.spec_imp_exists readable
        have fits : data.length ≤ 64 * 1024 * 1024 := by simpa [Slice.length,hb] using cap
        refine ⟨some (m,[(0#u64,sealNew k.1 0#u64 (.base data))]),?_⟩
        unfold image
        rw [hs,hp]
        refine ⟨⟨rfl,data,opened,rfl⟩,rfl,⟨?_,data,.full _ _ fits,hb⟩,?_⟩
        · intro i wire mem
          simp at mem
          rw [mem.1]
          simp [genesisKey]
        · simp [Preservation.read,genesisKey,freshCodec,hb]
  let dst := fun k => Classical.choose (each k)
  have spec (k) : image k (dst k) := Classical.choose_spec (each k)
  refine ⟨dst,?_,?_⟩
  · intro k
    have h := (spec k).2
    cases hp : plain k <;> cases hd : dst k <;> rw [hp,hd] at h <;> grind
  · intro k
    refine ⟨(spec k).1,?_⟩
    intro m bytes hp
    have h := (spec k).2
    rw [hp] at h
    cases hd : dst k with
    | none => simp [hd] at h
    | some v =>
      obtain ⟨n,c⟩ := v
      rw [hd] at h
      exact ⟨c,by rw [h.1],h.2.2⟩


-- The source file map is supplied by verification of the old signed tree. The
-- new commit ID must bind the actual transferred tree, not the old ciphertext.
def genesis (anchor : Oid) (writer : Key) : State := ⟨anchor, fun _ => none, [writer], []⟩

theorem independent_publication {oldSign newSign : Evidence} {pin past : Log}
    {start old : State} {branch : Ref} {tip : Oid}
    (published : Run oldSign pin start past old) (origin : start.heads branch = none)
    (selected : old.heads branch = some tip)
    (files : Oid → Git.Tree (Chain A)) (plain : Git.Tree Bytes)
    (valid : Git.Related pack limit secret lookup (files tip) plain)
    (codec : ∀ path e payload, unpack path (secret e) e (pack path e payload) = some payload)
    (key : Bytes) (freshCodec : ∀ path b, openNew path key 0#u64 (sealNew path 0#u64 (.base b)) = some (.base b))
    (newId : Git.Tree (Chain B) → Oid) (anchor : Oid) (writer : Key)
    (fresh : writer ∉ old.active) (unretired : writer ∉ old.retired)
    (canSign : ∀ dst, Git.Related sealNew 0 (fun _ => key) (genesisKey key) dst plain →
      newSign [] anchor ⟨writer,.write branch none (some (newId dst))⟩)
    (unusableSuffix : Log) :
    tip ∈ roots (past ++ unusableSuffix) ∧
    ∃ dst final, Git.Related sealNew 0 (fun _ => key) (genesisKey key) dst plain ∧
      (∀ k, Transferred (unpack k.1) lookup (sealNew k.1) (files tip k) (dst k)) ∧
      Run newSign [] (genesis anchor writer) [⟨writer,.write branch none (some (newId dst))⟩] final ∧
      final.heads branch = some (newId dst) ∧
      ∀ k, k ∈ old.active ∨ k ∈ old.retired → k ∉ final.active := by
  obtain ⟨dst,related,transfer⟩ := snapshot valid codec key freshCodec
  let final := {genesis anchor writer with heads := Function.update (fun _ => none) branch (some (newId dst))}
  refine ⟨(retains_historical_tip published selected).resolve_left (by simp [origin]),
    dst,final,related,fun k => (transfer k).1,?_,by simp [final],?_⟩
  · exact .step (canSign dst related) (by simp [genesis]) (by simp [genesis])
      (by simp [advance,genesis,final]) .stop
  · intro k prior active
    have eq : k = writer := by simpa [final,genesis] using active
    subst k
    exact prior.elim fresh unretired

-- Selecting the whole tree cannot silently turn one failed read into deletion.
theorem unreadable_stops_transfer {decode : Bytes → Std.U64 → A → Option Payload}
    {encode : Std.U64 → Payload → B} {m : Nat} {c : Chain A}
    (bad : read decode lookup c = ok none) :
    ¬ ∃ out, Transferred decode lookup encode (some (m,c)) out := by
  rintro ⟨_ | ⟨_,_⟩,h⟩
  · exact h
  obtain ⟨_,b,opened,_⟩ := h
  have failure : read decode lookup c ⦃ r => r = none ⦄ := by rw [bad,WP.spec_ok]
  rw [opened,WP.spec_ok] at failure
  contradiction

end Publication.Continuity.Independent
