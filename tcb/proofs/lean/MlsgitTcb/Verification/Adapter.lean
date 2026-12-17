module
public import MlsgitTcb.Verification.Integrity
public import MlsgitTcb.Verification.Freshness
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb Publication Freshness MlsgitTcb.Verification
open Preservation (Bytes Buffer)

namespace Adapter

-- Recursive Git enumeration and byte splitting remain I/O/codec obligations.
-- The trie orders leaves by routing hash, not in the traversal's visit order.
structure Row where
  mode : Bytes
  width : mode.length = 6
  file : Freshness.File

def Row.leaf (separator : Bytes) (r : Row) : Integrity.Leaf :=
  (.File, r.mode ++ [58#u8] ++ r.file.path.val, List.intercalate separator (r.file.current.map (·.val)))

def content : Integrity.Leaf → Bool
  | (.File,_,_) => true
  | (.Meta,_,_) => false

abbrev Sources := Oid → Bytes → Option Blob
abbrev Parents := Oid → List Oid

-- Compare the signed count with distinct real visits, including deferred
-- inherited leaves. No assumption that every signed file was visited.
structure Collected (separator : Bytes) (parents : Parents) (source : Sources) (x : Oid)
    (d : Publication.Evidence) (leaves : List Integrity.Leaf) (rows : List Row) : Prop where
  distinct : (rows.map (Row.leaf separator)).Nodup
  listed : rows.map (Row.leaf separator) ⊆ leaves.filter content
  count : rows.length = (leaves.filter content).length
  parentsBound : ∀ r ∈ rows, ∀ c ∈ r.file.parents,
    ∃ y ∈ parents x, source y r.file.path.val = some c.parent
  ceiling : ∀ r ∈ rows, ∃ top, (r.file.epochs.val.map (·.val)).max? = some top ∧ top ≤ d.sealEpoch.val
  accumulated : ∃ out, Batch (rows.map Row.file) out ∧ out.val = d.blocks.val

-- A successful visit binds the previous wire digest, not merely the sequence number.
private theorem link {decode digest path i prev floor bs es}
    (run : Read decode digest path i prev floor bs es) (j : Nat) (b : Buffer)
    (atIndex : bs[j]? = some b) :
    (decode b).link.val = ((bs.take j).foldl (fun _ x => digest x) prev).val := by
  induction run generalizing j b with
  | stop => simp at atIndex
  | @visit n prev floor x xs e tail checked _ ih =>
    cases j with
    | zero =>
      simp at atIndex; subst b
      have spec := binding (decode x) path prev n floor xs.isEmpty
      rw [checked, WP.spec_ok] at spec
      exact ((spec e).mp rfl).2.1
    | succ j => simpa using ih j b (by simpa using atIndex)

-- Compose the actual AAD encoder with the checked wire record. Version, kind and
-- group are supplied by the codec; position, path and link follow from the visit.
def Framed (f : Freshness.File) (i : Nat) (b : Buffer) :=
  let w := f.decode b
  let prev := (f.current.take i).foldl (fun _ x => f.digest x) f.empty
  ∀ (v : Std.U32) (kind group : Buffer),
    kind.length < 2^32 → group.length < 2^32 → w.path.length < 2^32 → w.link.length < 2^32 →
    15 + 4 + 4 + kind.length + 4 + group.length + 4 + w.path.length + 8 + 8 + 4 + w.link.length ≤ Std.Usize.max →
    delta.block_aad_bytes v kind group w.path w.epoch w.seq (decide (i ≠ 0)) w.link ⦃ encoded =>
      encoded.val = blockAadSpec v.val kind.val group.val f.path.val w.epoch.val i (decide (i ≠ 0)) prev.val ⦄

-- A block below its first-publication epoch requires the entire same-path prefix
-- from ONE actual commit parent. An arbitrary collection of matching chunks is insufficient.
def Bound (parents : Parents) (source : Sources) (x : Oid) (epoch : Nat) (f : Freshness.File) :=
  ∀ i b, f.current[i]? = some b →
    (f.decode b).path.val = f.path.val ∧ (f.decode b).seq.val = i ∧
    (f.decode b).link.val = ((f.current.take i).foldl (fun _ x => f.digest x) f.empty).val ∧
    Framed f i b ∧ (f.epoch b).val ≤ epoch ∧
    ((f.epoch b).val = epoch ∨ ∃ y ∈ parents x, ∃ blocks, source y f.path.val = some blocks ∧
      ∀ j ≤ i, ∃ a z, f.current[j]? = some a ∧ blocks[j]? = some z ∧ a.val = z.val)

variable {sep : Bytes} {ps : Parents} {source : Sources} {x : Oid} {d : Publication.Evidence}
    {leaves : List Integrity.Leaf} {rows : List Row}

private theorem bind_row (trace : Collected sep ps source x d leaves rows) (ok : d.authorized)
    (r : Row) (mem : r ∈ rows) : Bound ps source x d.epoch.val r.file := by
  intro i b atIndex
  obtain ⟨epochs,checked⟩ := read_spec r.file.read
  obtain ⟨path,seq,_⟩ := checked i b atIndex
  obtain ⟨top,maximum,cap⟩ := trace.ceiling r mem
  obtain ⟨_,sameEpoch,_,_,_,guard⟩ := ok
  have le : (r.file.epoch b).val ≤ d.epoch.val := by
    have member : (r.file.epoch b).val ∈ r.file.epochs.val.map (·.val) := by
      rw [epochs]
      exact List.mem_map.mpr ⟨_,List.mem_map.mpr ⟨b,List.mem_of_getElem? atIndex,rfl⟩,rfl⟩
    exact ((List.max?_eq_some_iff.mp maximum).2 _ member).trans (cap.trans sameEpoch.le)
  have previous := link r.file.read i b atIndex
  refine ⟨path,by simpa using seq,previous,?_,le,?_⟩
  · intro v kind group hk hg hp hl room
    let w := r.file.decode b
    apply WP.spec_mono (block_aad_bytes_spec v kind group w.path w.epoch w.seq _ w.link hk hg hp hl room)
    intro encoded frame
    have pos : w.seq.val = i := by simpa using seq
    dsimp only [w] at frame pos
    rw [frame,pos,path,previous]
  by_cases inherited : Inherited r.file.current r.file.parents i
  · obtain ⟨c,member,matched⟩ := inherited
    obtain ⟨y,old,eq⟩ := trace.parentsBound r mem c member
    exact Or.inr ⟨y,old,c.parent,eq,matched⟩
  obtain ⟨out,acc,eq⟩ := trace.accumulated
  have cut := Nat.le_of_not_gt (mt (inherited_iff r.file.current r.file.parents i).mp inherited)
  have emitted : r.file.epoch b ∈ d.blocks.val := by
    rw [← eq,flattened acc]
    refine List.mem_flatMap.mpr ⟨r.file,List.mem_map.mpr ⟨r,mem,rfl⟩,List.mem_map.mpr ⟨b,?_,rfl⟩⟩
    refine List.mem_iff_getElem?.mpr ⟨i - firstNew r.file.parents,?_⟩
    rw [List.getElem?_drop,Nat.add_sub_of_le cut,atIndex]
  obtain ⟨k,hk,atK⟩ := List.mem_iff_getElem.mp emitted
  exact Or.inl (Nat.le_antisymm le (by rw [← atK]; exact guard k hk))

-- From the extracted import loop to EVERY content leaf of ANY presentation
-- matching the authenticated root, even after later deletion or signer retirement.
theorem first_exposure {G E : Type} (ps : Parents) (source : Sources) (sep : Bytes)
    (facts : List Entry → Entry → Oid → Publication.Evidence)
    (api : List Entry → Entry → protocol.ImportGraph G Oid E) (seen : G → Oid → Bool)
    (contract : ∀ p e, ImportWalk.Adapter (api p e) seen ps (fun x => (facts p e x).guards))
    (finite : ∀ t, ImportWalk.Fits ps t) (xs : List Entry) (g out : G) (empty : ∀ x, seen g x = false)
    (replayed : incremental api [] g xs = ok (some out)) (x : Oid) (known : seen out x = true)
    (collected : ∀ p e, (facts p e x).otherChecks → ∃ rows, Collected sep ps source x (facts p e x) leaves rows)
    (hash : Bytes → Preservation.Key) {shown ins bs l r}
    (signedTree : Integrity.Built hash leaves ins l) (display : Integrity.Built hash shown bs r)
    (safe : Integrity.NoCollision hash ins bs) (root : l.val = r.val) :
    ∃ a e b, xs = a ++ e :: b ∧ ¬ Covered ps a x ∧ Covered ps (a ++ [e]) x ∧
      (facts a e x).authorized ∧ ∀ path blob, (seal.LeafKind.File,path,blob) ∈ shown →
        ∃ row : Row, row.leaf sep = (.File,path,blob) ∧
          path.drop 7 = row.file.path.val ∧ Bound ps source x (facts a e x).epoch.val row.file := by
  have audit := Integrity.audit_range ps facts api seen contract finite xs g out empty replayed [x]
  have member : ∀ y ∈ [x], seen out y = true := by simpa using known
  obtain ⟨_,a,e,b,shape,before,after,auth⟩ := audit.mp member x (by simp)
  obtain ⟨rows,trace⟩ := collected a e auth.1
  have perm := (trace.distinct.subperm trace.listed).perm_of_length_le (by simp [trace.count])
  refine ⟨a,e,b,shape,before,after,auth,?_⟩
  intro path blob leaf
  rw [← Integrity.tree_binding hash signedTree display safe root] at leaf
  obtain ⟨row,mem,eq⟩ := List.mem_map.mp (perm.mem_iff.mpr (List.mem_filter.mpr ⟨leaf,rfl⟩))
  refine ⟨row,eq,?_,bind_row trace auth row mem⟩
  have pathEq := congrArg (fun x : Integrity.Leaf => x.2.1) eq
  change (row.mode ++ [58#u8]) ++ row.file.path.val = path at pathEq
  have length : (row.mode ++ [58#u8]).length = 7 := by simp [row.width]
  rw [← pathEq, ← length, List.drop_left]

end Adapter
