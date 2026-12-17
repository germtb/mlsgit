module
public import MlsgitTcb.Verification.Preservation
public import MlsgitTcb.Verification.Import
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb Preservation MlsgitTcb.Verification

namespace Integrity

-- The key includes the six-byte Git mode and colon. The adapter supplies sorted leaves.
abbrev Leaf := seal.LeafKind × Bytes × Bytes
variable (hash : Bytes → Preservation.Key)

-- Every internal pairing, including duplication of the last subtree at an odd level.
-- Keep the actual hash inputs so collision resistance is only required on this execution.
inductive Built : List Leaf → List Bytes → Key → Prop where
  | leaf (kind : seal.LeafKind) (path : Buffer) (blob : Bytes) (raw : alloc.vec.Vec Std.U8)
      (small : path.length < 2^32) (fits : 2 + 4 + path.length + 32 ≤ Std.Usize.max)
      (frame : seal.merkle_leaf_preimage kind path (hash blob) = ok raw) :
      Built [(kind,path.val,blob)] [raw.val,blob] (hash raw.val)
  | pair {xs ys ins bs l r} (left : Built xs ins l) (right : Built ys bs r)
      (raw : alloc.vec.Vec Std.U8) (frame : seal.merkle_node_preimage l r = ok raw) :
      Built (xs ++ ys) (raw.val :: (ins ++ bs)) (hash raw.val)

def NoCollision (xs ys : List Bytes) :=
  ∀ a ∈ xs, ∀ b ∈ ys, (hash a).val = (hash b).val → a = b

private theorem separate {kind : seal.LeafKind} {path : Buffer} {h l r : Key} {x y : alloc.vec.Vec Std.U8}
    (small : path.length < 2^32) (fits : 2 + 4 + path.length + 32 ≤ Std.Usize.max)
    (leaf : seal.merkle_leaf_preimage kind path h = ok x)
    (node : seal.merkle_node_preimage l r = ok y) : x.val ≠ y.val :=
  (merkle_preimages_domain_separated_and_injective kind kind path path h h l r l r x x y y
    small fits small fits leaf leaf node node).1

-- Unlike a blanket assumption of SHA injectivity this gives a concrete collision alternative.
theorem tree_binding {xs ys ins bs l r} (a : Built hash xs ins l) (b : Built hash ys bs r)
    (safe : NoCollision hash ins bs) (root : l.val = r.val) : xs = ys := by
  induction a generalizing ys bs r with
  | leaf k p blob raw small fits frame =>
    cases b with
    | leaf k' p' blob' raw' small' fits' frame' =>
      have eq := safe _ (by exact List.mem_cons_self) _ (by exact List.mem_cons_self) root
      have h := merkle_leaf_preimage_spec k p (hash blob) small fits
      have h' := merkle_leaf_preimage_spec k' p' (hash blob') small' fits'
      rw [frame, WP.spec_ok] at h
      rw [frame', WP.spec_ok] at h'
      rw [h,h'] at eq
      have sz : p.val.length = p'.val.length := by
        have := congrArg List.length eq
        simp [be32U8] at this
        omega
      have sameTag := congrArg (fun bs => bs[1]?) eq
      have tag : k = k' := by cases k <;> cases k' <;> simp_all [leafKindTag]
      have parts := List.append_inj eq (by simp [be32U8,sz])
      have path := (List.append_inj parts.1 (by simp [be32U8])).2
      exact by rw [tag,path,safe blob (by simp) blob' (by simp) parts.2]
    | pair _ _ raw' node =>
      exact False.elim (separate small fits frame node (safe _ List.mem_cons_self _ List.mem_cons_self root))
  | @pair _ _ _ _ a b left right raw frame ihl ihr =>
    cases b with
    | leaf _ _ _ _ small fits leaf =>
      exact False.elim (separate small fits leaf frame (safe _ List.mem_cons_self _ List.mem_cons_self root).symm)
    | @pair us vs cs ds c d left' right' raw' node =>
      have eq := safe _ List.mem_cons_self _ List.mem_cons_self root
      have h := merkle_node_preimage_spec a b
      have h' := merkle_node_preimage_spec c d
      rw [frame, WP.spec_ok] at h
      rw [node, WP.spec_ok] at h'
      rw [h,h'] at eq
      have parts := List.append_inj eq (by simp)
      have hl := (List.append_inj parts.1 (by simp)).2
      congr 1
      · exact ihl left' (fun x hx y hy => safe x (by simp [hx]) y (by simp [hy])) hl
      · exact ihr right' (fun x hx y hy => safe x (by simp [hx]) y (by simp [hy])) parts.2

end Integrity

namespace Integrity
open Publication

-- Structural policy, not a claim that arbitrary ciphertext-shaped input hides a secret.
structure Inspection where
  metadata : Bytes → Bool
  encrypted : Bytes → Bytes → Bool
  message : Oid → Bool
  tree : Oid → List Leaf

def Inspection.check (v : Inspection) (x : Oid) : Bool :=
  v.message x && (v.tree x).all fun (kind,path,blob) => match kind with
    | .File => !v.metadata path && v.encrypted path blob
    | .Meta => v.metadata path

-- The first exposure of a commit can be under any branch, even as a merge ancestor.
private theorem exposure {ps : Oid → List Oid} {x : Oid} {p xs : List Entry}
    (endSeen : Covered ps (p ++ xs) x) (fresh : ¬Covered ps p x) :
    ∃ a e b, xs = a ++ e :: b ∧ Covered ps (p ++ a ++ [e]) x ∧ ¬Covered ps (p ++ a) x := by
  induction xs generalizing p with
  | nil => exact False.elim (fresh (by simpa using endSeen))
  | cons e xs ih =>
    by_cases now : Covered ps (p ++ [e]) x
    · exact ⟨[],e,xs,rfl,by simpa,by simpa⟩
    obtain ⟨a,f,b,eq,h,n⟩ := ih (p := p ++ [e]) (by simpa using endSeen) now
    exact ⟨e::a,f,b,by simp [eq],by simpa using h,by simpa using n⟩

-- A successful replay makes range audit a membership test, including after signer retirement.
theorem audit_range {G E : Type} (ps : Oid → List Oid)
    (facts : List Entry → Entry → Oid → Evidence)
    (api : List Entry → Entry → protocol.ImportGraph G Oid E) (seen : G → Oid → Bool)
    (contract : ∀ p e, ImportWalk.Adapter (api p e) seen ps (fun x => (facts p e x).guards))
    (finite : ∀ t, ImportWalk.Fits ps t) (xs : List Entry) (g out : G) (empty : ∀ x, seen g x = false)
    (replayed : incremental api [] g xs = ok (some out)) (range : List Oid) :
    (∀ x ∈ range, seen out x = true) ↔
      ∀ x ∈ range, Covered ps xs x ∧ ∃ a e b, xs = a ++ e :: b ∧
        ¬Covered ps a x ∧ Covered ps (a ++ [e]) x ∧ (facts a e x).authorized := by
  have spec := first_publication_authorization ps facts api seen contract finite xs g empty
  rw [replayed, WP.spec_ok] at spec
  have full := spec.1.mp rfl
  have exactSet := spec.2 out rfl
  constructor
  · intro member x hx
    have known := (exactSet x).mp (member x hx)
    obtain ⟨a,e,b,h,now,prior⟩ := exposure (ps := ps) (p := []) (xs := xs) (x := x)
      (by simpa using known) (by simp [Covered,roots])
    exact ⟨known,a,e,b,h,by simpa using prior,by simpa using now,by simpa using full a e b h x now prior⟩
  · exact fun valid x hx => (exactSet x).mpr (valid x hx).1

-- Propagate first-publication inspection through arbitrary future rewrites and deletion.
-- An alternate presentation under the same authenticated root cannot introduce plaintext.
theorem protected_history (v : Inspection) (ps : Oid → List Oid) (xs : List Entry)
    (facts : List Entry → Entry → Oid → Evidence)
    (full : Full ps (fun p e x => (facts p e x).authorized) [] xs)
    (inspected : ∀ p e x, (facts p e x).otherChecks → v.check x = true)
    (x : Oid) (known : Covered ps xs x)
    (hash : Bytes → Preservation.Key) {left right ins bs l r}
    (signed : Built hash left ins l) (shown : Built hash right bs r)
    (padded : ∀ f, f ∈ left ↔ f ∈ v.tree x)
    (safe : NoCollision hash ins bs) (root : l.val = r.val) :
    v.message x = true ∧ ∀ kind path blob, (kind,path,blob) ∈ right →
      (kind = .Meta ∧ v.metadata path = true) ∨
      (kind = .File ∧ v.metadata path = false ∧ v.encrypted path blob = true) := by
  obtain ⟨a,e,b,h,now,prior⟩ := exposure (ps := ps) (p := []) (xs := xs) (x := x)
    (by simpa using known) (by simp [Covered,roots])
  have result := inspected _ _ _ (full a e b h x now prior).1
  simp only [Inspection.check, Bool.and_eq_true, List.all_eq_true] at result
  rw [← tree_binding hash signed shown safe root]
  refine ⟨result.1, ?_⟩
  intro kind path blob mem
  have ok := result.2 _ ((padded _).mp mem)
  cases kind <;> simpa using ok

-- Distinct framing families. File kinds and box contexts are fields within a family;
-- the previous-key label is intentionally shared between HKDF info and AAD.
inductive Domain where
  | block | box | boxSig | epoch | commit | publication | fileKey | boxKey | prev | commitment
  | database | journal | recovery
  deriving DecidableEq

def label : Domain → String
  | .block => "mlsgit-block-v1"
  | .box => "mlsgit-box-v1"
  | .boxSig => "mlsgit-box-sig-v1"
  | .epoch => "mlsgit-epoch-meta-v11"
  | .commit => "mlsgit-seal-v2"
  | .publication => "mlsgit-publication-v1\x00"
  | .fileKey => "mlsgit-file-key"
  | .boxKey => "mlsgit-box-key-v2"
  | .prev => "mlsgit-prev-key-v1"
  | .commitment => "mlsgit-secret-commit-v1"
  | .database => "mlsgit-sqlite-v3"
  | .journal => "mlsgit-epoch-secrets-v1"
  | .recovery => "MLSR1"

def tag (d : Domain) := (label d).toList.map Char.toNat

set_option maxHeartbeats 2000000 in
private theorem distinct (a b : Domain) :
    (tag a).take (min (tag a).length (tag b).length) =
    (tag b).take (min (tag a).length (tag b).length) → a = b := by
  cases a <;> cases b <;> decide

theorem domain_separation (a b : Domain) (x y : List Nat)
    (same : tag a ++ x = tag b ++ y) : a = b ∧ x = y := by
  have h := congrArg (List.take (min (tag a).length (tag b).length)) same
  rw [List.take_append_of_le_length (Nat.min_le_left _ _),
    List.take_append_of_le_length (Nat.min_le_right _ _)] at h
  have eq := distinct a b h
  subst b
  exact ⟨rfl, List.append_cancel_left same⟩

end Integrity
